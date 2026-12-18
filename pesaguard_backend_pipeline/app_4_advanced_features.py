"""
Enterprise-grade, modern, and production-ready PesaGuard Advanced Features API.
Integrates webhook management, RBAC, email notifications, escalation rules,
on-call schedules, advanced search, rate limiting, and audit logging.
"""

from __future__ import annotations

from environment import (
    required_env,
    runtime_environment,
    validate_cloudflare_r2_environment,
    validate_google_oidc_environment,
)
from communications.urls import (
    admin_forgot_password_url, admin_password_reset_url, app_redirect_url, app_url,
    is_url_for, public_url,
)
from communications.urls import app_url, public_url

import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import base64
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from io import BytesIO
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlencode, urlparse

import jwt
import qrcode
import requests
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import Flask, Response, jsonify, redirect, request, g, send_file
from sqlalchemy import func, or_
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm.attributes import flag_modified
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException

from pesaguard_backend_pipeline.webhook_manager import WebhookManager
from pesaguard.modules.identity.auth_rbac import FIRST_PLATFORM_OPERATOR_TENANT
from pesaguard_backend_pipeline.auth_rbac import AuthenticationUnavailable, AuthRBAC, IdentityAccessService, RefreshTokenRotationInProgress, _ensure_revocation_store_ready, _jwt_signing_key, configure_revocation_store, dev_auth_bypass_active_for_request, dev_auth_bypass_principal, require_auth, require_tenant_access, require_resource_access, get_current_user, session_policy_for_roles, trusted_cookie_auth_origin
from pesaguard_backend_pipeline.rate_limiter import ENABLE_REDIS_RATE_LIMITING, RateLimiter, rate_limit, get_rate_limit_status
from pesaguard_backend_pipeline.email_service import EmailService
from pesaguard_backend_pipeline.escalation_engine import EscalationEngine
from pesaguard_backend_pipeline.on_call_service import OnCallService
from pesaguard_backend_pipeline.search_engine import AdvancedSearchEngine
from pesaguard_backend_pipeline.action_audit import (
    ActionAuditEntry,
    ActionAuditRecord,
    persist_audit_event,
)
from pesaguard_backend_pipeline.onboarding_roles import ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
from pesaguard.infrastructure.database import create_database_engine, create_session_factory
from pesaguard.modules.identity.google_oidc import (
    GoogleOIDCError,
    verify_google_id_token,
)
from pesaguard.modules.identity.account_projection import (
    identity_status as _identity_status,
    upsert_user_identity as _upsert_user_identity_projection,
)
from pesaguard.modules.identity.device_identity import (
    browser_and_os as _browser_and_os,
    upsert_device_identity as _upsert_device_identity,
)
from pesaguard.modules.identity.session_records import add_user_session
from pesaguard.modules.identity.role_bindings import bind_organization_role
from pesaguard.modules.identity.tenant_bootstrap import (
    allow_legacy_registration_in_test_context,
    lock_registration_email,
    new_account_tenant_id,
)
from pesaguard.modules.identity.google_oauth_client import (
    GOOGLE_TOKEN_ENDPOINT,
    exchange_code_for_id_token,
)
from pesaguard.modules.identity.google_oauth_state import (
    consume_oauth_state,
    create_oauth_state,
)
from pesaguard.modules.identity.google_oauth_accounts import (
    GoogleSignIn,
    link_google_account,
)
from pesaguard_backend_pipeline.models import (
    AccountLifecycleRequest,
    Base,
    Discrepancy,
    Report,
    DeadLetter,
    UserAccount,
    GoogleOAuthState,
    UserIdentity,
    OnboardingEvidenceDocument,
    OnboardingSubmission,
    OnboardingSubmissionRevision,
    OnboardingVerificationRequest,
    OnboardingApplicationDecision,
    OnboardingInformationRequest,
    OnboardingReapplication,
    OnboardingAppeal,
    TenantLifecycleEvent,
    OnboardingAgreementAcceptance,
    OrganizationInvitation,
    DeviceIdentity,
    PasswordCredential,
    PasswordHistory,
    PasswordPolicy,
    PasswordResetState,
    PasswordResetRequestLimit,
    EmailNotification,
    Organization,
    OrganizationApproval,
    OrganizationMembership,
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    OnboardingTimelineEvent,
    OnboardingPartner,
    PartnerReferral,
    PartnerReferralAttribution,
    OnboardingProvisioningJob,
    OnboardingInAppNotification,
    MpesaIntegration,
    MpesaServiceConfiguration,
    PaymentProvider,
    PublicStatusSnapshot,
    Team,
    UserSession,
    ApiKeyRecord,
    MFAChallenge,
    PasswordlessChallenge,
    PlatformIdentity,
    TenantRecord,
    ServiceIdentity,
    ApiClientIdentity,
    ExternalIdentity,
    IAMRole,
    IAMPermission,
    IAMRolePermission,
    IAMRoleBinding,
    MFAFactor,
    MFARecovery,
    MFAPolicy,
    MFAEvent,
)
from pesaguard_backend_pipeline.tenant_settings import TenantSettingsStore
from pesaguard_backend_pipeline.data_protection import encrypt_value, decrypt_value
from pesaguard.modules.identity.otp import OtpRateLimited, issue_otp, verify_otp
from pesaguard.modules.identity.email import normalize_email as _normalize_registration_email
from pesaguard_backend_pipeline.communications.models import CommunicationOtpChallenge
from pesaguard_backend_pipeline.communications.models import (
    CommunicationConsent,
    CommunicationPreference,
)
from pesaguard_backend_pipeline.communications.mailer import (
    AccessUpdatedEmail,
    MailResult,
    OnboardingSavedReminderEmail,
    VerificationStatusEmail,
    dispatch_email_template,
    send_account_notice_email,
    send_credentials_changed_email,
    send_email_change_verification_email,
    send_excess_otp_attempts_email,
    send_login_security_otp_email,
    send_new_login_detected_email,
    send_password_reset_email,
    send_password_reset_otp_email,
    send_resend_otp_email,
    send_verification_otp_email,
    send_welcome_onboarding_email,
    send_team_invite_email,
)
from pesaguard_backend_pipeline.security_helpers import (
    get_client_ip,
    is_trusted_proxy_request,
)

configure_logging = lambda: None  # Import from logging_utils if available
logger = logging.getLogger("pesaguard.advanced_features")

from pesaguard_backend_pipeline.app import app

if getattr(app, "_got_first_request", False):
    app._got_first_request = False

from pesaguard_backend_pipeline.onboarding_workflow_routes import (
    _activation_email_notification,
    _enqueue_workspace_activation_email,
    _event as _onboarding_event,
    _notify as _onboarding_notify,
    _serialize_information_request,
    bp as onboarding_workflow_bp,
    configure_onboarding_session_factory,
)
from pesaguard_backend_pipeline.assisted_onboarding_intake import (
    create_assisted_onboarding_blueprint,
)

if onboarding_workflow_bp.name not in app.blueprints:
    app.register_blueprint(onboarding_workflow_bp)
if "assisted_onboarding_intake" not in app.blueprints:
    app.register_blueprint(create_assisted_onboarding_blueprint())


def _idempotent_route(rule, **options):
    """Register a route so repeated imports/reloads of this module stay safe.

    Flask's uniqueness constraint is on the ENDPOINT name, not on the URL rule:
    the same rule may legitimately be registered more than once with different
    methods (e.g. ``POST /webhooks`` to create and ``GET /webhooks`` to list).
    Deduping on the rule alone silently dropped the second registration and made
    those methods answer 405 Method Not Allowed, so we key on
    (endpoint, methods) instead.
    """
    if getattr(app, "_got_first_request", False):
        def _noop(view_func):
            return view_func
        return _noop

    def decorator(view_func):
        endpoint = options.get("endpoint") or view_func.__name__
        methods = {str(m).upper() for m in (options.get("methods") or ["GET"])}

        # Same endpoint already bound (module reload) â€” keep the existing view.
        if endpoint in app.view_functions:
            return view_func

        # Same rule already serving every method requested â€” nothing to add.
        for existing_rule in app.url_map.iter_rules():
            if existing_rule.rule != rule:
                continue
            existing_methods = {str(m).upper() for m in (existing_rule.methods or set())}
            if methods.issubset(existing_methods):
                return view_func

        route_options = {k: v for k, v in options.items() if k != "endpoint"}
        return app.route(rule, endpoint=endpoint, **route_options)(view_func)

    return decorator


DATABASE_URL = required_env("DATABASE_URL")


def create_db_engine(url: str):
    """Create a robust database engine with appropriate pooling and timeout settings."""
    engine = create_database_engine(
        url,
        connect_timeout=5,
        sqlite_pool_mode="static",
    )
    _instrument_engine_query_timing(engine)
    return engine


def _instrument_engine_query_timing(engine) -> None:
    try:
        from metrics import instrument_engine_query_timing
        instrument_engine_query_timing(engine)
    except Exception:
        logger.debug("Engine query timing instrumentation skipped.", exc_info=True)


engine = create_db_engine(DATABASE_URL)
SessionLocal = create_session_factory(engine)
configure_revocation_store(engine, SessionLocal)
configure_onboarding_session_factory(app, SessionLocal)

email_service = EmailService()
settings_store = TenantSettingsStore()

ERROR_CODE_TAXONOMY = {
    "missing_credentials": {"status_code": 400, "description": "Request is missing username or password."},
    "invalid_credentials": {"status_code": 401, "description": "Authentication failed for the supplied credentials."},
    "not_authenticated": {"status_code": 401, "description": "Authentication token is missing or expired."},
    "missing_token": {"status_code": 400, "description": "A token value is required for this action."},
    "invalid_request": {"status_code": 400, "description": "Request payload is malformed or missing required fields."},
    "tenant_access_denied": {"status_code": 403, "description": "The caller does not have access to the requested tenant."},
    "resource_not_found": {"status_code": 404, "description": "The requested resource does not exist."},
    "rate_limit_exceeded": {"status_code": 429, "description": "The client exceeded the allowed request rate."},
    "internal_server_error": {"status_code": 500, "description": "The server encountered an unexpected error."},
}


def _request_id_value() -> str:
    return request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID") or str(uuid.uuid4())


def _redis_fail_closed_config() -> Dict[str, Any]:
    """Return production Redis defaults and fail-closed controls for auth/session infrastructure."""
    return {
        "enabled": bool(os.getenv("REDIS_URL") or os.getenv("ENABLE_REDIS_RATE_LIMITING", "0") == "1"),
        "url": os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        "ssl": os.getenv("REDIS_SSL", "0") == "1",
        "password": os.getenv("REDIS_PASSWORD"),
        "socket_timeout": int(os.getenv("REDIS_SOCKET_TIMEOUT", "3")),
        "socket_connect_timeout": int(os.getenv("REDIS_CONNECT_TIMEOUT", "3")),
        "fail_closed": os.getenv("PESAGUARD_FAIL_CLOSED_REDIS", "1") == "1",
    }


def _evaluate_session_risk(
    tenant_id: Optional[str] = None,
    user_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    device_id: Optional[str] = None,
    known_devices: Optional[List[str]] = None,
    country: Optional[str] = None,
    known_country: Optional[str] = None,
    signals_override: Optional[Dict[str, bool]] = None,
    tenant_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Score trusted login signals against tenant-configurable weights and actions."""
    policy = tenant_policy or _auth_risk_policy_for_tenant(tenant_id)
    signals: Dict[str, bool] = dict(signals_override or {})
    known_devices = set((known_devices or []) if isinstance(known_devices, list) else [])
    signals.setdefault("new_device", bool(device_id and device_id not in known_devices))
    signals.setdefault("new_location", bool(country and known_country and country.upper() != str(known_country).upper()))
    if user_agent:
        signals.setdefault("suspicious_user_agent", any(marker in user_agent.lower() for marker in ("curl/", "bot", "python-requests", "wget")))
    if ip_address:
        try:
            signals.setdefault("link_local_ip", ipaddress.ip_address(ip_address).is_link_local)
        except ValueError:
            signals.setdefault("invalid_ip", True)

    risk_score = sum(
        float(weight) for signal, weight in policy["weights"].items() if signals.get(signal)
    )
    risk_score = min(1.0, max(0.0, risk_score))
    risk_level = "high" if risk_score >= policy["high_threshold"] else "medium" if risk_score >= policy["medium_threshold"] else "low"
    action = policy["high_action"] if risk_level == "high" else policy["medium_action"] if risk_level == "medium" else "allow"
    requires_reauth = action == "require_mfa"
    alert_summary = "session risk elevated" if risk_level != "low" else "session risk within policy"

    return {
        "tenant_id": tenant_id,
        "user_id": user_id,
        "risk_score": round(risk_score, 3),
        "risk_level": risk_level,
        "action": action,
        "requires_reauth": requires_reauth,
        "signals": signals,
        "alert": {
            "level": risk_level,
            "summary": alert_summary,
            "channels": ["audit_log", "security_alert"] if requires_reauth else ["audit_log"],
        },
    }


_DEFAULT_AUTH_RISK_POLICY = {
    "medium_threshold": 0.35,
    "high_threshold": 0.70,
    "medium_action": "require_mfa",
    "high_action": "block",
    "privileged_operation_requires_mfa": True,
    "unusual_login_minimum_samples": 5,
    "unusual_login_hour_deviation": 6,
    "impossible_travel_minimum_speed_kmh": 900,
    "weights": {
        "new_device": 0.20,
        "new_location": 0.25,
        "impossible_travel": 0.70,
        "unusual_login_time": 0.20,
        "multiple_failed_attempts": 0.25,
        "credential_compromise": 0.80,
        "suspicious_ip": 0.60,
        "high_risk_session": 0.60,
        "privileged_operation": 0.15,
        "suspicious_user_agent": 0.15,
        "link_local_ip": 0.20,
    },
}


def _auth_risk_policy_for_tenant(tenant_id: Optional[str]) -> Dict[str, Any]:
    """Resolve validated risk controls from environment and tenant settings."""
    policy = {
        **_DEFAULT_AUTH_RISK_POLICY,
        "weights": dict(_DEFAULT_AUTH_RISK_POLICY["weights"]),
        "suspicious_ip_cidrs": [],
        "compromised_ip_addresses": [],
    }
    raw = os.getenv("PESAGUARD_AUTH_RISK_POLICY", "")
    if raw:
        try:
            configured = json.loads(raw)
            if isinstance(configured, dict):
                policy.update({key: value for key, value in configured.items() if key != "weights"})
                if isinstance(configured.get("weights"), dict):
                    policy["weights"].update(configured["weights"])
        except (TypeError, json.JSONDecodeError):
            logger.error("PESAGUARD_AUTH_RISK_POLICY is invalid JSON; using defaults")
    try:
        tenant_config = settings_store.get(str(tenant_id)) if tenant_id and hasattr(settings_store, "get") else {}
        tenant_policy = tenant_config.get("authentication_risk_policy", {}) if isinstance(tenant_config, dict) else {}
        if isinstance(tenant_policy, dict):
            policy.update({key: value for key, value in tenant_policy.items() if key != "weights"})
            if isinstance(tenant_policy.get("weights"), dict):
                policy["weights"].update(tenant_policy["weights"])
    except Exception:
        logger.warning("Unable to resolve tenant authentication risk policy", exc_info=True)

    for key, default in (("medium_threshold", 0.35), ("high_threshold", 0.70)):
        try:
            policy[key] = min(1.0, max(0.0, float(policy[key])))
        except (TypeError, ValueError):
            logger.warning("Invalid authentication risk threshold %s; using default", key)
            policy[key] = default
    if policy["high_threshold"] <= policy["medium_threshold"]:
        policy["high_threshold"] = min(1.0, policy["medium_threshold"] + 0.01)

    for key, default, minimum, maximum in (
        ("unusual_login_minimum_samples", 5, 1, 1000),
        ("unusual_login_hour_deviation", 6.0, 0.0, 12.0),
        ("impossible_travel_minimum_speed_kmh", 900.0, 1.0, 20_000.0),
    ):
        try:
            value = int(policy[key]) if key == "unusual_login_minimum_samples" else float(policy[key])
            policy[key] = min(maximum, max(minimum, value))
        except (KeyError, TypeError, ValueError, OverflowError):
            logger.warning("Invalid authentication risk control %s; using default", key)
            policy[key] = default

    for key, parser in (
        ("suspicious_ip_cidrs", ipaddress.ip_network),
        ("compromised_ip_addresses", ipaddress.ip_address),
    ):
        configured_values = policy.get(key, [])
        if not isinstance(configured_values, (list, tuple, set)):
            logger.warning("Invalid authentication risk control %s; expected a list", key)
            policy[key] = []
            continue
        valid_values = []
        for value in list(configured_values)[:2048]:
            try:
                valid_values.append(str(parser(str(value).strip(), strict=False)) if key == "suspicious_ip_cidrs" else str(parser(str(value).strip())))
            except ValueError:
                logger.warning("Ignoring invalid value in authentication risk control %s", key)
        policy[key] = valid_values

    for signal, weight in list(policy["weights"].items()):
        try:
            policy["weights"][signal] = min(1.0, max(0.0, float(weight)))
        except (TypeError, ValueError):
            policy["weights"].pop(signal, None)
    if policy.get("medium_action") not in {"require_mfa", "block", "allow"}:
        policy["medium_action"] = "require_mfa"
    if policy.get("high_action") not in {"block", "review", "require_mfa"}:
        policy["high_action"] = "block"
    return policy


def _trusted_location_from_request() -> Dict[str, Any]:
    """Read proxy-provided geo data only when deployment explicitly trusts that proxy."""
    if (
        os.getenv("PESAGUARD_TRUST_GEO_HEADERS", "0").strip().lower()
        not in {"1", "true", "yes"}
        or not is_trusted_proxy_request(request)
    ):
        return {}
    location: Dict[str, Any] = {}
    country = request.headers.get("X-Geo-Country", "").strip().upper()
    if re.fullmatch(r"[A-Z]{2}", country):
        location["country"] = country
    for header, field, minimum, maximum in (
        ("X-Geo-Latitude", "latitude", -90.0, 90.0),
        ("X-Geo-Longitude", "longitude", -180.0, 180.0),
    ):
        try:
            value = float(request.headers.get(header, ""))
            if minimum <= value <= maximum:
                location[field] = value
        except (TypeError, ValueError):
            pass
    return location


def _login_alert_country() -> str:
    if (
        os.getenv("PESAGUARD_TRUST_GEO_HEADERS", "0").strip().lower()
        not in {"1", "true", "yes"}
        or not is_trusted_proxy_request(request)
    ):
        return "Unknown"
    for header in ("CF-IPCountry", "X-Vercel-IP-Country", "X-Geo-Country"):
        country = request.headers.get(header, "").strip().upper()
        if re.fullmatch(r"[A-Z]{2}", country) and country != "XX":
            return country
    return "Unknown"


def _login_alert_device(user_agent: Optional[str]) -> str:
    browser, operating_system = _browser_and_os(user_agent)
    user_agent_lower = (user_agent or "").lower()
    if "iphone" in user_agent_lower:
        operating_system = "iPhone"
    elif "ipad" in user_agent_lower:
        operating_system = "iPad"
    if browser != "Unknown browser":
        return f"{browser} on {operating_system}" if operating_system != "Unknown OS" else browser
    if operating_system in {"iOS", "iPadOS", "Android"}:
        return f"{operating_system} device"
    if operating_system != "Unknown OS":
        return f"{operating_system} Workstation"
    return "Unknown device"


def _send_login_detected_alert_for_email(
    user_id: str, email: Optional[str], login_session_id: str, *, admin_account: bool = False,
) -> None:
    email = str(email or "").strip()
    if not email:
        return
    ip_address = get_client_ip(request) or "Unknown"
    try:
        ip_address = str(ipaddress.ip_address(ip_address))
    except ValueError:
        ip_address = "Unknown"
    result = send_new_login_detected_email(
        to=email,
        user_id=user_id,
        login_event_id=login_session_id,
        ip_address=ip_address,
        country=_login_alert_country(),
        device=_login_alert_device(request.headers.get("User-Agent")),
        occurred_at=_now_utc(),
        **({"admin_account": True} if admin_account else {}),
    )
    if not result.ok:
        logger.error(
            "New login alert delivery failed (user_id=%s, session_id=%s, error_code=%s).",
            user_id,
            login_session_id,
            result.error_code or "EMAIL_DELIVERY_FAILED",
        )


def _should_send_new_login_alert(risk_result: Dict[str, Any]) -> bool:
    """Notify only after a completed authentication from a new device or location."""
    signals = risk_result.get("signals") if isinstance(risk_result, dict) else {}
    if not isinstance(signals, dict):
        return False
    return bool(signals.get("new_device") or signals.get("new_location"))


def _send_login_detected_alert(user_record: UserAccount, login_session_id: str) -> None:
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).one_or_none()
        login_session = session.query(UserSession).filter_by(
            id=login_session_id,
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
        ).one_or_none()
        session_metadata = (
            login_session.session_metadata
            if login_session and isinstance(login_session.session_metadata, dict)
            else {}
        )
        risk = session_metadata.get("risk") if isinstance(session_metadata.get("risk"), dict) else {}
        signals = risk.get("signals") if isinstance(risk.get("signals"), dict) else {}
        if account is not None and login_session is not None and signals.get("new_device") is True:
            attributes = account.attributes if isinstance(account.attributes, dict) else {}
            if (
                attributes.get("email_verified") is True
                and isinstance(account.email, str)
                and account.email.strip()
            ):
                user_agent = str(login_session.user_agent or "")
                browser, operating_system = _browser_and_os(user_agent)
                user_agent_lower = user_agent.lower()
                device_type = (
                    "Tablet"
                    if "ipad" in user_agent_lower
                    else "Mobile device"
                    if any(marker in user_agent_lower for marker in ("iphone", "android", "mobile"))
                    else "Computer"
                )
                location = (
                    login_session.location_info
                    if isinstance(login_session.location_info, dict)
                    else {}
                )
                sign_in_timestamp = login_session.issued_at
                if sign_in_timestamp.tzinfo is None:
                    sign_in_timestamp = sign_in_timestamp.replace(tzinfo=timezone.utc)
                else:
                    sign_in_timestamp = sign_in_timestamp.astimezone(timezone.utc)
                details = {
                    "recipient_s_name": account.username,
                    "sign_in_timestamp": sign_in_timestamp,
                    "device_type": device_type,
                    "browser": browser,
                    "operating_system": operating_system,
                    "security_notification_explanation": (
                        "This alert was sent because your PesaGuard account was accessed "
                        "from a device not previously associated with it."
                    ),
                    "instructions_if_the_sign_in_is_unfamiliar": (
                        "If this was not you, reset your password and review active sessions "
                        "from your account security settings."
                    ),
                }
                country = str(location.get("country") or "").strip()
                if country and len(country) <= 64:
                    details["approximate_location_if_safely_available"] = country
                from pesaguard_backend_pipeline.communications.email_catalog import (
                    queue_catalog_email_for_account,
                )

                try:
                    notification = queue_catalog_email_for_account(
                        session,
                        key="new_device_sign_in",
                        tenant_id=account.tenant_id,
                        account=account,
                        event_id=login_session.id,
                        action_url=app_url("/dashboard"),
                        details=details,
                        event_timestamp=sign_in_timestamp,
                        idempotency_key=f"new-device-sign-in/{account.id}/{login_session.id}",
                    )
                    if notification is None:
                        logger.warning(
                            "New-device sign-in alert suppressed (user_id=%s, session_id=%s).",
                            account.id,
                            login_session.id,
                        )
                    else:
                        session.commit()
                    return
                except (SQLAlchemyError, ValueError) as error:
                    session.rollback()
                    logger.error(
                        "New-device sign-in alert could not be queued (user_id=%s, session_id=%s, error_type=%s).",
                        account.id,
                        login_session.id,
                        type(error).__name__,
                    )
                    return
        admin_account = account is not None and AuthRBAC.has_role(account, "super-admin")
    _send_login_detected_alert_for_email(
        user_record.id, user_record.email, login_session_id,
        admin_account=admin_account,
    )


def _queue_suspicious_sign_in_alert(
    user_record: UserAccount,
    risk_result: Dict[str, Any],
) -> None:
    signals = risk_result.get("signals")
    if not isinstance(signals, dict):
        return
    signal_labels = {
        "credential_compromise": "possible credential compromise",
        "suspicious_ip": "sign-in from a suspicious network",
        "impossible_travel": "impossible-travel pattern",
        "high_risk_session": "high-risk session history",
        "revoked_device": "attempt from a revoked device",
    }
    detected = sorted(
        label for signal, label in signal_labels.items() if signals.get(signal) is True
    )
    if not detected:
        return

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).one_or_none()
        if account is None:
            return
        detected_at = _now_utc()
        event_id = (
            f"{account.id}:suspicious-sign-in:"
            f"{detected_at.strftime('%Y%m%d')}"
        )
        user_agent = str(request.headers.get("User-Agent") or "")
        browser, operating_system = _browser_and_os(user_agent)
        details = {
            "recipient_s_name": account.username,
            "security_alert_classification": ", ".join(detected),
            "detection_timestamp": detected_at,
            "device_browser_information": f"{browser} on {operating_system}",
            "safe_explanation_of_the_suspicious_activity": (
                "PesaGuard detected sign-in activity that requires your attention. "
                "This signal is not proof that your account was compromised."
            ),
            "recommended_account_protection_steps": (
                "If you do not recognize this activity, request a password reset, "
                "review active sessions, and contact PesaGuard support."
            ),
            "password_reset_link": app_url("/forgot-password"),
            "support_security_reporting_link": public_url("/contact/security"),
        }
        from pesaguard_backend_pipeline.communications.email_catalog import (
            queue_catalog_email_for_account,
        )

        try:
            notification = queue_catalog_email_for_account(
                session,
                key="suspicious_sign_in",
                tenant_id=account.tenant_id,
                account=account,
                event_id=event_id,
                action_url=app_url("/dashboard"),
                details=details,
                event_timestamp=detected_at,
                idempotency_key=f"suspicious-sign-in/{account.id}/{detected_at:%Y%m%d}",
            )
            if notification is None:
                logger.warning(
                    "Suspicious sign-in alert suppressed (user_id=%s, event_id=%s).",
                    account.id,
                    event_id,
                )
            else:
                session.commit()
        except (SQLAlchemyError, ValueError) as error:
            session.rollback()
            logger.error(
                "Suspicious sign-in alert could not be queued (user_id=%s, event_id=%s, error_type=%s).",
                account.id,
                event_id,
                type(error).__name__,
            )


def _send_password_changed_alert(
    user_id: str,
    tenant_id: str,
    email: Optional[str],
    event_id: str,
) -> None:
    recipient = str(email or "").strip().lower()
    if not recipient:
        return
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one_or_none()
        attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
        if (
            account is None
            or str(account.email or "").strip().lower() != recipient
            or attributes.get("email_verified") is not True
        ):
            logger.warning(
                "Password change alert not queued (user_id=%s, reason=verified_account_unavailable).",
                user_id,
            )
            return

        event_timestamp = _now_utc()
        from communications.email_catalog import queue_catalog_email_for_account

        try:
            admin = AuthRBAC.has_role(account, "super-admin")
            recovery_url = admin_forgot_password_url() if admin else app_url("/forgot-password")
            notification = queue_catalog_email_for_account(
                session,
                key="password_changed",
                tenant_id=tenant_id,
                account=account,
                event_id=event_id,
                event_timestamp=event_timestamp,
                idempotency_key=f"password-changed/{user_id}/{event_id}",
                allow_suspended=True,
                action_url=recovery_url if admin else None,
                details={
                    "recipient_s_name": (
                        str(attributes.get("display_name") or "").strip()
                        or account.username
                    ),
                    "confirmation_of_successful_password_change": (
                        "Your password was changed successfully."
                    ),
                    "account_email": recipient,
                    "change_timestamp": event_timestamp,
                    "instructions_if_the_change_was_unauthorized": (
                        "If you did not make this change, reset your password and contact support immediately."
                    ),
                    "account_recovery_link": recovery_url,
                    "session_security_information_where_appropriate": (
                        "Previous sessions were revoked. Sign in again on your devices."
                    ),
                },
            )
            if notification is None:
                logger.warning(
                    "Password change alert suppressed by communication policy (user_id=%s).",
                    user_id,
                )
                return
            session.commit()
        except (SQLAlchemyError, ValueError) as error:
            session.rollback()
            logger.error(
                "Password change alert could not be queued (user_id=%s error_type=%s).",
                user_id,
                type(error).__name__,
            )


def _queue_mfa_security_email(
    session,
    account: UserAccount,
    *,
    key: str,
    event_id: str,
    event_timestamp: datetime,
    details: Dict[str, Any],
) -> bool:
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    if attributes.get("email_verified") is not True:
        logger.warning(
            "MFA security email not queued (user_id=%s reason=email_not_verified).",
            account.id,
        )
        return False
    from communications.email_catalog import queue_catalog_email_for_account

    notification = queue_catalog_email_for_account(
        session,
        key=key,
        tenant_id=account.tenant_id,
        account=account,
        event_id=event_id,
        event_timestamp=event_timestamp,
        template_variables={"event_timezone": "UTC"},
        details={
            "recipient_s_name": (
                str(attributes.get("display_name") or "").strip()
                or account.username
            ),
            **details,
        },
    )
    if notification is None:
        logger.warning(
            "MFA security email suppressed by communication policy (user_id=%s template=%s).",
            account.id,
            key,
        )
        return False
    return True


def _send_excess_otp_attempt_alert(
    user_id: str,
    email: Optional[str],
    challenge_id: str,
    purpose: str,
) -> None:
    email = str(email or "").strip()
    if not email:
        return
    result = send_excess_otp_attempts_email(
        to=email,
        user_id=user_id,
        challenge_id=challenge_id,
        purpose=purpose,
    )
    if not result.ok:
        logger.error(
            "Excess OTP attempts alert delivery failed (user_id=%s, challenge_id=%s, error_code=%s).",
            user_id,
            challenge_id,
            result.error_code or "EMAIL_DELIVERY_FAILED",
        )


def _send_credentials_changed_alert(
    user_id: str,
    tenant_id: str,
    event_id: str,
    credential_label: str,
) -> None:
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        email = account.email if account is not None else None
        admin_account = account is not None and AuthRBAC.has_role(account, "super-admin")
    if not email:
        logger.warning(
            "Credential change alert skipped because the account email is unavailable (user_id=%s).",
            user_id,
        )
        return
    result = send_credentials_changed_email(
        to=email,
        user_id=user_id,
        event_id=event_id,
        credential_label=credential_label,
        **({"admin_account": True} if admin_account else {}),
    )
    if not result.ok:
        logger.error(
            "Credential change alert delivery failed (user_id=%s, event_id=%s, error_code=%s).",
            user_id,
            event_id,
            result.error_code or "EMAIL_DELIVERY_FAILED",
        )


def _distance_km(first: Dict[str, Any], second: Dict[str, Any]) -> Optional[float]:
    try:
        lat1, lon1 = math.radians(float(first["latitude"])), math.radians(float(first["longitude"]))
        lat2, lon2 = math.radians(float(second["latitude"])), math.radians(float(second["longitude"]))
    except (KeyError, TypeError, ValueError):
        return None
    delta_lat, delta_lon = lat2 - lat1, lon2 - lon1
    value = math.sin(delta_lat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(delta_lon / 2) ** 2
    return 6371.0 * 2 * math.atan2(math.sqrt(value), math.sqrt(max(0.0, 1 - value)))


def require_privileged_operation_mfa(view_func):
    """Require fresh MFA for sensitive actions, bound to the caller's validated session."""
    @wraps(view_func)
    def guarded(*args, **kwargs):
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return view_func(*args, **kwargs)
        user = get_current_user()
        policy = _auth_risk_policy_for_tenant(user.tenant_id)
        if not policy.get("privileged_operation_requires_mfa", True):
            return view_func(*args, **kwargs)

        session_id = getattr(user, "session_id", None)
        payload = request.get_json(silent=True) or {}
        code = str(payload.get("mfa_code") or payload.get("recovery_code") or "").strip()
        webauthn_proof_id = str(payload.get("mfa_challenge_id") or "").strip()
        db_session = SessionLocal()
        try:
            auth_session = db_session.query(UserSession).filter_by(
                id=session_id,
                tenant_id=user.tenant_id,
                user_id=user.user_id,
                active=True,
                state="ACTIVE",
            ).first() if session_id else None
            account = db_session.query(UserAccount).filter_by(id=user.user_id, tenant_id=user.tenant_id).first()
            if auth_session is None or account is None:
                return _api_error("step_up_required", "A valid session-bound MFA proof is required for this operation.", 401)
            if not account.mfa_enabled:
                return _api_error("mfa_enrollment_required", "MFA enrollment is required for this privileged operation.", 403)

            session_risk = (auth_session.session_metadata or {}).get("risk", {})
            signals = dict(session_risk.get("signals", {}))
            signals["privileged_operation"] = True
            risk_result = _evaluate_session_risk(
                tenant_id=user.tenant_id,
                user_id=user.user_id,
                signals_override=signals,
                tenant_policy=policy,
            )
            if risk_result.get("action") in {"block", "review"}:
                return _api_error("operation_blocked_for_review", "This privileged operation is blocked by authentication risk policy.", 403)
            if code:
                if not _verify_mfa_code(account, code):
                    db_session.rollback()
                    return _api_error("mfa_required", "A valid MFA code is required for this privileged operation.", 401)
            elif webauthn_proof_id:
                proof = db_session.query(MFAChallenge).filter_by(
                    id=webauthn_proof_id,
                    tenant_id=user.tenant_id,
                    user_id=user.user_id,
                    challenge_type="webauthn_step_up",
                    status="verified",
                ).with_for_update().first()
                if (
                    proof is None
                    or _is_expired(proof.expires_at)
                    or (proof.challenge_data or {}).get("session_id") != session_id
                ):
                    db_session.rollback()
                    return _api_error("mfa_required", "A valid, unused WebAuthn step-up proof is required.", 401)
                proof.status = "consumed"
                _record_mfa_event(
                    db_session,
                    user.tenant_id,
                    user.user_id,
                    "step_up.webauthn.consumed",
                    "success",
                    challenge_id=proof.id,
                    details={"operation": request.endpoint or "privileged_operation"},
                )
            else:
                db_session.rollback()
                return _api_error("mfa_required", "A valid MFA proof is required for this privileged operation.", 401)
            auth_session.mfa_verified = True
            db_session.commit()
        finally:
            db_session.close()
        return view_func(*args, **kwargs)
    return guarded


def _api_success(payload: Any, status_code: int = 200, meta: Optional[Dict[str, Any]] = None):
    body = {
        "status": "success",
        "data": payload,
        "request_id": _request_id_value(),
        "tenant_id": request.headers.get("X-Tenant-ID") or os.getenv("TENANT_ID", "default"),
    }
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key not in body and key not in {"status", "error", "data", "request_id", "tenant_id", "meta", "ResultCode", "ResultDesc"}:
                body[key] = value
    if meta is not None:
        body["meta"] = meta
    return jsonify(body), status_code


def _api_error(code: str, message: str, status_code: int = 400, details: Optional[Dict[str, Any]] = None):
    body = {
        "status": "error",
        "error": {"code": code, "message": message},
        "request_id": _request_id_value(),
        "tenant_id": request.headers.get("X-Tenant-ID") or os.getenv("TENANT_ID", "default"),
        "ResultCode": 1,
        "ResultDesc": message,
    }
    if details:
        body["error"]["details"] = details
    return jsonify(body), status_code


def resolve_email_locale(tenant_id: str | None, user_id: str | None = None, settings_path=None) -> str:
    """Resolve the locale to use for email notifications based on tenant settings."""
    if not tenant_id:
        tenant_id = "default"
    if settings_path is not None:
        store = TenantSettingsStore(str(settings_path))
    else:
        store = settings_store

    tenant_settings = store.get(str(tenant_id))
    if not isinstance(tenant_settings, dict):
        return "en"

    if user_id:
        user_overrides = tenant_settings.get("user_locale_overrides") or {}
        if isinstance(user_overrides, dict):
            override = user_overrides.get(str(user_id)) or user_overrides.get(user_id)
            if override:
                return str(override)

        user_locales = tenant_settings.get("user_locales") or {}
        if isinstance(user_locales, dict):
            override = user_locales.get(str(user_id)) or user_locales.get(user_id)
            if override:
                return str(override)

    locale = tenant_settings.get("preferred_locale") or tenant_settings.get("locale")
    if locale:
        return str(locale)

    return "en"


def _record_action_audit(session, tenant_id: str, actor: str, action: str, details: Optional[Dict[str, Any]] = None) -> None:
    """Record an immutable audit trail entry for privileged operations."""
    details = dict(details or {})
    details.setdefault("reason", f"Privileged action completed: {action}.")
    resource_type = details.pop("resource_type", None)
    if not resource_type:
        resource_type = next(
            (kind for kind in ("webhook", "discrepancy", "provider", "user", "report") if kind in action),
            "administrative_operation",
        )
    resource_id = details.pop("resource_id", None) or next(
        (value for key, value in details.items() if key.endswith("_id")),
        None,
    )
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            actor_id=actor if actor != "system" else None,
            actor_type="system" if actor == "system" else "user",
            action=action,
            category="configuration" if resource_type in {"webhook", "provider"} else "operations",
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            request_id=request.headers.get("X-Request-ID", "").strip()[:128] or None,
            details=details,
        ),
    )
    session.commit()


def _incident_belongs_to_tenant(session, incident_id: str, tenant_id: str) -> Optional[Discrepancy]:
    """Fetch a discrepancy record ensuring absolute tenant isolation (IDOR protection)."""
    return (
        session.query(Discrepancy)
        .filter(Discrepancy.id == incident_id, Discrepancy.tenant_id == tenant_id)
        .first()
    )


def _auth_refresh_cookie_options() -> Dict[str, Any]:
    host = request.host.split(":", 1)[0].strip("[]").lower()
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    environment = runtime_environment()
    production = environment == "production"
    configured_domain = os.getenv("PESAGUARD_COOKIE_DOMAIN", "").strip()
    domain = ".pesaguard.co.ke" if production else (configured_domain or None)
    configured_secure = os.getenv("PESAGUARD_REFRESH_COOKIE_SECURE")
    if production or environment == "staging":
        secure = True
    elif configured_secure is not None:
        secure = configured_secure.strip().lower() in {"1", "true", "yes", "on"}
    else:
        secure = request.is_secure or (host not in local_hosts and bool(host))
    return {
        "domain": domain,
        "httponly": True,
        "secure": secure,
        "samesite": "Lax",
        "path": "/",
        "max_age": 30 * 24 * 60 * 60,
    }


def _set_auth_refresh_cookie(response: Response, token: str) -> None:
    cookie_name = os.getenv("PESAGUARD_REFRESH_COOKIE_NAME", "pesaguard_refresh_token").strip()
    response.set_cookie(cookie_name or "pesaguard_refresh_token", token, **_auth_refresh_cookie_options())


def _auth_session_cookie_options() -> Dict[str, Any]:
    options = _auth_refresh_cookie_options()
    options["path"] = "/"
    options["max_age"] = AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60
    return options


def _set_auth_session_cookie(response: Response, token: str) -> None:
    response.set_cookie("pesaguard_session", token, **_auth_session_cookie_options())


def _delete_auth_refresh_cookie(response: Response) -> None:
    cookie_name = os.getenv("PESAGUARD_REFRESH_COOKIE_NAME", "pesaguard_refresh_token").strip()
    options = _auth_refresh_cookie_options()
    response.delete_cookie(
        cookie_name or "pesaguard_refresh_token",
        domain=options["domain"],
        path=options["path"],
        secure=options["secure"],
        httponly=options["httponly"],
        samesite=options["samesite"],
    )


def _delete_auth_session_cookie(response: Response) -> None:
    options = _auth_session_cookie_options()
    response.delete_cookie(
        "pesaguard_session",
        domain=options["domain"],
        path="/",
        secure=options["secure"],
        httponly=options["httponly"],
        samesite=options["samesite"],
    )


def _new_session_id(prefix: str = "sess") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


@app.after_request
def _inject_security_headers(response: Response) -> Response:
    """Inject robust security and CORS headers into all API responses."""
    origin = request.headers.get("Origin", "").strip()
    configured_origins = {
        item.strip()
        for item in os.getenv(
            "PESAGUARD_CORS_ALLOWED_ORIGINS",
            "https://www.pesaguard.co.ke,https://app.pesaguard.co.ke,"
            "https://admin.pesaguard.co.ke,https://docs.pesaguard.co.ke,https://status.pesaguard.co.ke",
        ).split(",")
        if item.strip()
    }
    legacy_origin = os.getenv("PESAGUARD_ALLOWED_ORIGIN", "").strip()
    if legacy_origin:
        configured_origins.add(legacy_origin)
    if origin in configured_origins:
        response.headers["Access-Control-Allow-Origin"] = origin
        vary = {item.strip() for item in response.headers.get("Vary", "").split(",") if item.strip()}
        vary.add("Origin")
        response.headers["Vary"] = ", ".join(sorted(vary))
        response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = (
        "Accept, Content-Type, Authorization, Idempotency-Key, X-Request-ID, X-Correlation-ID"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    request_path = request.path.rstrip("/")
    if "/auth/" in request_path or request_path.endswith("/auth"):
        if response.cache_control.private:
            response.cache_control.no_store = True
        else:
            response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    if request_path.endswith(("/auth/logout", "/auth/logout-all")) and response.status_code < 400:
        _delete_auth_refresh_cookie(response)
        _delete_auth_session_cookie(response)
    elif (
        response.status_code < 400
        and request_path.endswith((
            "/auth/password/change",
            "/auth/password-reset/confirm",
            "/auth/reset-password",
        ))
    ):
        _delete_auth_refresh_cookie(response)
        _delete_auth_session_cookie(response)
    elif (
        response.status_code == 401
        and not request_path.endswith("/auth/refresh")
        and request.cookies.get("pesaguard_session")
    ):
        _delete_auth_session_cookie(response)
    elif dev_auth_bypass_active_for_request():
        return response
    elif "/auth/" in request_path and response.is_json:
        payload = response.get_json(silent=True)
        token_payload = payload
        if isinstance(token_payload, dict) and isinstance(token_payload.get("data"), dict):
            token_payload = token_payload["data"]
        access_token = (
            token_payload.get("access_token") or token_payload.get("token")
            if isinstance(token_payload, dict)
            else None
        )
        if isinstance(access_token, str) and access_token.strip():
            _set_auth_session_cookie(response, access_token.strip())
        refresh_token = token_payload.get("refresh_token") if isinstance(token_payload, dict) else None
        if isinstance(refresh_token, str) and refresh_token.strip():
            _set_auth_refresh_cookie(response, refresh_token.strip())
            token_payload.pop("refresh_token", None)
            response.set_data(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    return response


@app.errorhandler(HTTPException)
def handle_http_exception(error: HTTPException) -> Response:
    status_code = error.code or 500
    if request.path == "/auth" or request.path.startswith("/auth/"):
        if status_code in (400, 422):
            message = "Some information is missing or invalid. Review the required fields and try again."
        elif status_code == 401:
            message = "Your session has expired. Please sign in again to continue."
        elif status_code == 403:
            message = "You don't have permission to perform this action."
        elif status_code == 404:
            message = "We couldn't find what you're looking for."
        elif status_code == 409:
            message = "This request conflicts with your account's current state."
        elif status_code == 413:
            message = "The submitted content is too large. Choose a smaller file and try again."
        elif status_code == 429:
            message = "Too many requests. Please wait a moment and try again."
        elif status_code >= 500:
            message = "We're having trouble right now. Please try again in a moment."
        else:
            message = "We couldn't complete your request. Please try again."
        return jsonify({
            "error": error.name.lower().replace(" ", "_"),
            "message": message,
            "status_code": status_code,
        }), status_code

    return jsonify({
        "error": error.name.lower().replace(" ", "_"),
        "message": error.description,
        "status_code": status_code,
    }), status_code


@app.errorhandler(Exception)
def handle_internal_error(error: Exception) -> Response:
    logger.exception("Unhandled exception in Advanced Features API: %s", error)
    return jsonify({
        "error": "internal_server_error",
        "message": "An unexpected error occurred. Our engineering team has been notified.",
    }), 500


# ============================================================================
# AUTHENTICATION & TOKENS
# ============================================================================

_PBKDF2_ITERATIONS = 200_000
_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST_KIB = 65_536
_ARGON2_PARALLELISM = 2
_ARGON2_HASH_LENGTH = 32
_ARGON2_SALT_LENGTH = 16
_ARGON2_PARAMETERS = {
    "time_cost": _ARGON2_TIME_COST,
    "memory_cost_kib": _ARGON2_MEMORY_COST_KIB,
    "parallelism": _ARGON2_PARALLELISM,
    "hash_length": _ARGON2_HASH_LENGTH,
    "salt_length": _ARGON2_SALT_LENGTH,
    "version": 19,
}
_ARGON2 = PasswordHasher(
    time_cost=_ARGON2_TIME_COST,
    memory_cost=_ARGON2_MEMORY_COST_KIB,
    parallelism=_ARGON2_PARALLELISM,
    hash_len=_ARGON2_HASH_LENGTH,
    salt_len=_ARGON2_SALT_LENGTH,
)
_COMMON_PASSWORDS = frozenset({
    "password", "password123", "1234567890", "qwerty", "qwerty123", "letmein",
    "welcome", "admin", "admin123", "iloveyou", "monkey", "dragon", "changeme",
})


def _argon2_hash_password(password: str) -> str:
    return _ARGON2.hash(password)


def _argon2_verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_ARGON2.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError, TypeError, ValueError):
        return False


def _password_reset_token_hash(token: str, user_id: str = "") -> str:
    message = f"password_reset:{user_id}:{token}".encode("utf-8")
    return hmac.new(os.getenv("JWT_SECRET_KEY", "").encode("utf-8"), message, hashlib.sha256).hexdigest()


def _password_reset_request_email_hash(email: str) -> str:
    return _password_reset_token_hash(email, "request_rate_limit")


def _utc_datetime(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _password_reset_request_allowed(session, email: str, now: datetime) -> bool:
    email_hash = _password_reset_request_email_hash(email)
    values = {
        "email_hash": email_hash,
        "window_started_at": now,
        "request_count": 0,
        "last_requested_at": None,
        "created_at": now,
        "updated_at": now,
    }
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        session.execute(
            postgresql_insert(PasswordResetRequestLimit)
            .values(**values)
            .on_conflict_do_nothing(index_elements=["email_hash"])
        )
    elif dialect == "sqlite":
        session.execute(
            sqlite_insert(PasswordResetRequestLimit)
            .values(**values)
            .on_conflict_do_nothing(index_elements=["email_hash"])
        )
    elif session.query(PasswordResetRequestLimit).filter_by(email_hash=email_hash).first() is None:
        session.add(PasswordResetRequestLimit(**values))
        session.flush()

    rate_limit_row = session.query(PasswordResetRequestLimit).filter_by(
        email_hash=email_hash,
    ).with_for_update().one()
    window_started_at = _utc_datetime(rate_limit_row.window_started_at)
    last_requested_at = (
        _utc_datetime(rate_limit_row.last_requested_at)
        if rate_limit_row.last_requested_at is not None else None
    )
    if last_requested_at and now - last_requested_at < timedelta(seconds=60):
        return False
    if now - window_started_at >= timedelta(hours=1):
        rate_limit_row.window_started_at = now
        rate_limit_row.request_count = 0
    if rate_limit_row.request_count >= 5:
        return False
    rate_limit_row.request_count += 1
    rate_limit_row.last_requested_at = now
    rate_limit_row.updated_at = now
    return True


def _password_recovery_correlation_id() -> str:
    for header in ("X-Correlation-ID", "X-Request-ID"):
        candidate = str(request.headers.get(header) or "").strip()
        if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", candidate):
            return candidate
    return uuid.uuid4().hex


def _active_password_credential(session, user_id: str, tenant_id: str) -> Optional[PasswordCredential]:
    return session.query(PasswordCredential).filter_by(
        user_id=user_id,
        tenant_id=tenant_id,
        status="ACTIVE",
    ).order_by(PasswordCredential.changed_at.desc()).first()


def _password_matches(user_record: UserAccount, password: str) -> tuple[bool, bool]:
    """Return (valid, legacy) while keeping credential verification server-side."""
    with SessionLocal() as session:
        credential = _active_password_credential(session, user_record.id, user_record.tenant_id)
        if credential is not None:
            return _argon2_verify_password(credential.password_hash, password), False
    try:
        computed = _hash_password(password, user_record.password_salt or "")
        return hmac.compare_digest(computed, user_record.password_hash or ""), True
    except (TypeError, ValueError):
        return False, True


def _password_was_used(session, account: UserAccount, password: str) -> bool:
    current = _active_password_credential(session, account.id, account.tenant_id)
    if current is not None and _argon2_verify_password(current.password_hash, password):
        return True
    history_rows = session.query(PasswordHistory).filter_by(
        user_id=account.id,
        tenant_id=account.tenant_id,
    ).order_by(PasswordHistory.created_at.desc()).limit(12).all()
    return any(_argon2_verify_password(row.password_hash, password) for row in history_rows)


def _store_password_credential_hash(
    session,
    account: UserAccount,
    encoded: str,
    reason: str,
) -> PasswordCredential:
    """Activate a pre-hashed Argon2id credential and retain the prior hash in history."""
    if not encoded.startswith("$argon2id$"):
        raise ValueError("invalid_password_hash")
    current = _active_password_credential(session, account.id, account.tenant_id)

    now = _now_utc()
    if current is not None:
        session.add(PasswordHistory(
            history_id=f"ph_{uuid.uuid4().hex[:16]}",
            user_id=account.id,
            tenant_id=account.tenant_id,
            password_hash=current.password_hash,
            algorithm=current.algorithm,
            parameters=current.parameters or _ARGON2_PARAMETERS,
            created_at=now,
        ))
        current.status = "REVOKED"
        current.revoked_at = now
        current.revoked_reason = reason

    credential = PasswordCredential(
        credential_id=f"cred_{uuid.uuid4().hex[:16]}",
        user_id=account.id,
        tenant_id=account.tenant_id,
        password_hash=encoded,
        # nosec B106: this is the Argon2id algorithm identifier, not a secret.
        algorithm="argon2id",
        parameters=_ARGON2_PARAMETERS,
        version=1,
        status="ACTIVE",
        created_at=now,
        changed_at=now,
        expires_at=now + timedelta(days=int(os.getenv("PESAGUARD_PASSWORD_EXPIRY_DAYS", "90"))),
    )
    session.add(credential)
    account.password_hash = None
    account.password_salt = None
    attrs = dict(account.attributes or {})
    attrs["password_expires_at"] = credential.expires_at.isoformat()
    account.attributes = attrs
    return credential


def _rotate_password_credential(session, account: UserAccount, password: str, reason: str) -> PasswordCredential:
    """Revoke the active password, preserve its hash in history, and issue Argon2id."""
    if _password_was_used(session, account, password):
        raise ValueError("password_reuse")

    return _store_password_credential_hash(
        session,
        account,
        _argon2_hash_password(password),
        reason,
    )


def _hash_password(password: str, salt_hex: str) -> str:
    """Compute secure PBKDF2-HMAC-SHA256 password hashes."""
    salt = bytes.fromhex(salt_hex)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS).hex()


def _password_policy_error(password: Any) -> Optional[str]:
    """Return a policy failure without imposing predictable character classes."""
    if not isinstance(password, str):
        return "Password must be a string."
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if len(password) > 128:
        return "Password must not exceed 128 characters."
    if len(set(password.casefold())) < 4:
        return "Password does not contain enough variation."
    if password.casefold() in _COMMON_PASSWORDS:
        return "Password is too common."
    if os.getenv("PESAGUARD_HIBP_ENABLED", "0").strip().lower() in {"1", "true", "yes"}:
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        try:
            response = requests.get(
                f"https://api.pwnedpasswords.com/range/{digest[:5]}",
                headers={"Add-Padding": "true", "User-Agent": "PesaGuard-password-policy"},
                timeout=2,
            )
            if response.status_code != 200:
                return "Password breach screening is temporarily unavailable."
            suffix = digest[5:]
            if any(line.split(":", 1)[0].strip().upper() == suffix for line in response.text.splitlines() if ":" in line):
                return "Password has appeared in a known breach."
        except requests.RequestException:
            return "Password breach screening is temporarily unavailable."
    return None


def _validate_password(password: str) -> bool:
    return _password_policy_error(password) is None


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _is_expired(value: Optional[datetime]) -> bool:
    """Compare database timestamps safely regardless of driver timezone behavior."""
    if value is None:
        return True
    normalized = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return normalized <= _now_utc()


def _upsert_user_identity(
    session,
    account: UserAccount,
    *,
    email_verified: Optional[bool] = None,
    email_verified_at: Optional[datetime] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    display_name: Optional[str] = None,
    phone: Optional[str] = None,
    phone_verified: Optional[bool] = None,
) -> UserIdentity:
    """Preserve the legacy helper while delegating identity projection ownership."""
    return _upsert_user_identity_projection(
        session,
        account,
        now=_now_utc(),
        email_verified=email_verified,
        email_verified_at=email_verified_at,
        first_name=first_name,
        last_name=last_name,
        display_name=display_name,
        phone=phone,
        phone_verified=phone_verified,
    )


def _get_user_account_by_email(email: str, tenant_id: Optional[str] = None) -> Optional[UserAccount]:
    normalized = (email or "").strip().lower()
    if not normalized:
        return None
    session = SessionLocal()
    try:
        query = session.query(UserAccount).filter(UserAccount.email == normalized)
        if tenant_id:
            query = query.filter(UserAccount.tenant_id == tenant_id)
        return query.order_by(UserAccount.created_at.desc()).first()
    finally:
        session.close()


def _resolve_local_user(identifier: str, tenant_id: Optional[str] = None) -> Optional[UserAccount]:
    """Resolve an account by either username or email for internal local-auth flows."""
    value = (identifier or "").strip()
    if not value:
        return None

    normalized = value.lower()
    session = SessionLocal()
    try:
        query = session.query(UserAccount)
        if tenant_id:
            query = query.filter(UserAccount.tenant_id == tenant_id)
        user = query.filter(
            (UserAccount.username == value) |
            (UserAccount.email == normalized)
        ).order_by(UserAccount.created_at.desc()).first()
        return user
    finally:
        session.close()


def _build_local_jwt_user(user_record: UserAccount):
    roles = AuthRBAC._normalize_roles_for_token(
        list(user_record.roles or []) or ["auditor"]
    )
    permissions = AuthRBAC._get_permissions_for_roles(roles)
    return IdentityAccessService.create_principal(
        user_id=user_record.id,
        username=user_record.username,
        tenant_id=user_record.tenant_id,
        roles=roles,
        permissions=permissions,
    )


def _persist_email_verification(user_record: UserAccount, token: Optional[str] = None) -> str:
    generated = token or secrets.token_urlsafe(24)
    attrs = dict(user_record.attributes or {})
    attrs["email_verification"] = {
        "token": generated,
        "expires_at": (_now_utc() + timedelta(minutes=30)).isoformat(),
    }
    attrs["email_verified"] = False
    attrs.setdefault("onboarding_completed", False)
    user_record.attributes = attrs
    return generated


def _mask_email(email: Optional[str]) -> Optional[str]:
    if not email or "@" not in email:
        return None
    local, domain = email.rsplit("@", 1)
    if len(local) <= 3:
        masked = f"{local[:1]}***"
    else:
        masked = f"{local[:2]}***{local[-1:]}"
    return f"{masked}@{domain}"


def _is_production_environment() -> bool:
    return runtime_environment() == "production"


def _allow_test_verification_tokens() -> bool:
    return not _is_production_environment() and runtime_environment() in {"test", "development", "dev", "local"}


def _auth_email_delivery_fields(
    result: MailResult,
    *,
    now: datetime,
    correlation_id: Optional[str] = None,
) -> Dict[str, Any]:
    provider = getattr(result, "provider", None)
    if provider not in {"resend", "smtp"}:
        provider = None
    provider_message_id = getattr(result, "message_id", None)
    if not isinstance(provider_message_id, str) or not provider_message_id.strip():
        provider_message_id = None
    else:
        provider_message_id = provider_message_id.strip()[:255]
    accepted = bool(result.ok)
    return {
        "provider": provider,
        "provider_message_id": provider_message_id,
        "delivery_status": "accepted" if accepted else "failed",
        "correlation_id": correlation_id,
        "provider_accepted_at": now if accepted else None,
        "failed_at": None if accepted else now,
        "delivery_updated_at": now,
    }


def _deliver_verification_email(
    tenant_id: str,
    user_id: str,
    email: Optional[str],
    token: str,
    *,
    is_resend: bool = False,
) -> MailResult:
    """Submit a verification code; provider acceptance does not confirm inbox delivery."""
    subject = "Verify your PesaGuard account"
    if not email:
        return MailResult(False, error_code="EMAIL_DELIVERY_FAILED", error_reason="MISSING_RECIPIENT")
    with SessionLocal() as lookup:
        active_challenge = lookup.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        otp_window_id = active_challenge.id if active_challenge is not None else uuid.uuid4().hex

    mailer = send_resend_otp_email if is_resend else send_verification_otp_email
    result = mailer(to=email, code=token, expires_in_minutes=5, user_id=user_id, otp_window_id=otp_window_id)
    accepted = result.ok
    error = result.error_code
    status = "sent" if accepted else "failed"
    now = _now_utc()

    session = SessionLocal()
    try:
        session.add(EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="email_verification",
            subject=subject,
            status=status,
            content_hash=hashlib.sha256(f"verification:{email}".encode("utf-8")).hexdigest(),
            error_message=error,
            **_auth_email_delivery_fields(result, now=now),
            sent_at=now if accepted else None,
            created_at=now,
        ))
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is not None:
            context = dict(challenge.context_json or {})
            context["delivery_status"] = "SENT" if accepted else "FAILED"
            if accepted:
                context.pop("delivery_failed", None)
            else:
                context["delivery_failed"] = True
            challenge.context_json = context
        if not accepted and status == "failed":
            session.query(PasswordlessChallenge).filter_by(
                user_id=user_id,
                tenant_id=tenant_id,
                status="pending",
            ).update({PasswordlessChallenge.status: "delivery_failed"}, synchronize_session=False)
        session.commit()
    finally:
        session.close()
    return result


def _send_welcome_email_once(user_record: UserAccount) -> None:
    """Record the welcome email after provider acceptance, not inbox delivery."""
    session = SessionLocal()
    try:
        stored = session.get(UserAccount, user_record.id)
        if stored is None:
            logger.error("Welcome email skipped because the account disappeared (user_id=%s).", user_record.id)
            return
        attributes = dict(stored.attributes or {})
        if attributes.get("welcome_email_sent_at") or attributes.get("welcomeEmailSentAt"):
            return
        identity = session.get(UserIdentity, stored.id)
        full_name = (
            (identity.display_name if identity else None)
            or " ".join(filter(None, (
                identity.first_name if identity else None,
                identity.last_name if identity else None,
            )))
            or stored.username
            or "there"
        )
        result = send_welcome_onboarding_email(
            to=stored.email or "",
            full_name=full_name,
            dashboard_url=app_url("/onboarding"),
            user_id=stored.id,
        )
        if result.ok:
            sent_at = _now_utc().isoformat()
            attributes["welcome_email_sent_at"] = sent_at
            attributes["welcomeEmailSentAt"] = sent_at
            stored.attributes = attributes
            session.commit()
            user_record.attributes = attributes
        else:
            logger.error(
                "Welcome email delivery failed (user_id=%s, error_code=%s).",
                stored.id,
                result.error_code or "EMAIL_DELIVERY_FAILED",
            )
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Welcome email state persistence failed (user_id=%s).", user_record.id)
    finally:
        session.close()


def _deliver_password_reset_email(
    tenant_id: str,
    user_id: str,
    email: Optional[str],
    token: str,
    otp_window_id: str,
) -> bool:
    """Persist reset-email delivery status without storing the one-time code."""
    subject = "Reset your PesaGuard password"
    if not email:
        return False
    result = send_password_reset_otp_email(
        to=email,
        code=token,
        expires_in_minutes=5,
        user_id=user_id,
        otp_window_id=otp_window_id,
    )
    delivered = result.ok
    error = result.error_code
    status = "sent" if delivered else "failed"
    now = _now_utc()
    session = SessionLocal()
    try:
        session.add(EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="password_reset",
            subject=subject,
            status=status,
            content_hash=hashlib.sha256(f"password-reset:{email or ''}".encode("utf-8")).hexdigest(),
            error_message=error,
            **_auth_email_delivery_fields(result, now=now),
            sent_at=now if delivered else None,
            created_at=now,
        ))
        if status == "failed":
            challenge = session.get(CommunicationOtpChallenge, otp_window_id)
            if challenge is not None:
                context = dict(challenge.context_json or {})
                context["delivery_failed"] = True
                challenge.context_json = context
        session.commit()
    finally:
        session.close()
    if status == "failed":
        logger.error("Password reset email delivery failed: %s", error)
    return delivered or status == "skipped"


def _deliver_password_reset_link(
    tenant_id: str,
    user_id: str,
    email: str,
    reset_id: str,
    reset_url: str,
    correlation_id: Optional[str] = None,
    *,
    admin: bool = False,
) -> bool:
    result = send_password_reset_email(
        to=email,
        reset_url=reset_url,
        user_id=user_id,
        reset_id=reset_id,
        expires_in_minutes=15,
        correlation_id=correlation_id,
        admin=admin,
    )
    delivered = result.ok
    now = _now_utc()
    session = SessionLocal()
    try:
        session.add(EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="password_reset",
            subject="Reset your PesaGuard Admin password" if admin else "Reset your PesaGuard password",
            status="sent" if delivered else "failed",
            content_hash=hashlib.sha256(
                f"password-reset-link:{user_id}:{reset_id}".encode("utf-8")
            ).hexdigest(),
            error_message=result.error_code if not delivered else None,
            **_auth_email_delivery_fields(
                result,
                now=now,
                correlation_id=correlation_id,
            ),
            sent_at=now if delivered else None,
            created_at=now,
        ))
        session.commit()
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Password reset email audit persistence failed (user_id=%s).", user_id)
    finally:
        session.close()
    logger.info(
        "Password reset email provider outcome (correlation_id=%s, user_id=%s, "
        "provider=%s, delivery_status=%s, provider_message_id=%s, error_code=%s).",
        correlation_id or "unavailable",
        user_id,
        getattr(result, "provider", None) or "none",
        "accepted" if delivered else "failed",
        getattr(result, "message_id", None) or "none",
        result.error_code if not delivered else "none",
    )
    if not delivered:
        logger.error(
            "Password reset link delivery failed (correlation_id=%s, user_id=%s, error_code=%s).",
            correlation_id or "unavailable",
            user_id,
            result.error_code or "EMAIL_DELIVERY_FAILED",
        )
    return delivered


def _create_email_verification_state(
    session,
    account: UserAccount,
    *,
    pending_registration: Optional[Dict[str, Any]] = None,
    next_path: Optional[str] = None,
) -> str:
    """Issue a hashed 6-digit OTP with a 5-minute expiry and resend cooldown."""
    latest = session.query(CommunicationOtpChallenge).filter_by(
        tenant_id=account.tenant_id,
        recipient=account.email or "",
        purpose="email_verification",
    ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
    latest_context = dict(latest.context_json or {}) if latest is not None else {}
    retry_after_delivery_failure = bool(
        latest_context.get("delivery_failed") or latest_context.get("delivery_status") == "FAILED"
    )
    challenge_context = {"user_id": account.id, "delivery_status": "PENDING"}
    if pending_registration is not None:
        challenge_context["pending_registration"] = pending_registration
    validated_next_path = _validated_post_otp_path(next_path) if next_path else None
    if validated_next_path:
        challenge_context["next_path"] = validated_next_path
    try:
        _, token = issue_otp(
            session,
            tenant_id=account.tenant_id,
            recipient=account.email or "",
            purpose="email_verification",
            ttl_seconds=300,
            ip_address=get_client_ip(request) if request else None,
            context=challenge_context,
            allow_immediate_retry=retry_after_delivery_failure,
        )
    except OtpRateLimited as exc:
        if exc.reason == "resend_cooldown" and latest is not None and not latest.consumed_at:
            expiry = latest.expires_at
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry > _now_utc():
                latest_context = dict(latest.context_json or {})
                latest_context["user_id"] = account.id
                if pending_registration is not None:
                    latest_context["pending_registration"] = pending_registration
                if validated_next_path:
                    latest_context["next_path"] = validated_next_path
                latest.context_json = latest_context
        raise
    session.query(PasswordlessChallenge).filter_by(
        user_id=account.id,
        tenant_id=account.tenant_id,
        status="pending",
    ).update({PasswordlessChallenge.status: "revoked"}, synchronize_session=False)
    session.add(PasswordlessChallenge(
        id=f"email_verify_{uuid.uuid4().hex[:16]}",
        user_id=account.id,
        tenant_id=account.tenant_id,
        token_hash=_password_reset_token_hash(token, account.id),
        status="pending",
        created_at=_now_utc(),
        expires_at=_now_utc() + timedelta(minutes=5),
        attempts=0,
    ))
    attrs = dict(account.attributes or {})
    attrs["email_verified"] = False
    attrs["email_verification_expires_at"] = (_now_utc() + timedelta(minutes=5)).isoformat()
    attrs.pop("email_verification", None)
    account.attributes = attrs
    return token


def _registration_audit(session, account: UserAccount, action: str, outcome: str = "success") -> None:
    session.add(ActionAuditEntry(
        tenant_id=account.tenant_id,
        actor="anonymous",
        actor_type="anonymous",
        action=action,
        category="authentication",
        outcome=outcome,
        resource_type="user_identity",
        resource_id=account.id,
        details={"email_hash": _password_reset_token_hash(account.email or "")},
        idempotency_key=f"{action}:{account.id}:{uuid.uuid4().hex}",
    ))


def _apply_pending_registration_update(
    session,
    account: UserAccount,
    pending_registration: Optional[Dict[str, Any]],
) -> Dict[str, Optional[str]]:
    if pending_registration is None:
        return {}
    if not isinstance(pending_registration, dict):
        raise ValueError("invalid_pending_registration")

    username = pending_registration.get("username")
    encoded_password = pending_registration.get("password_hash")
    if (
        not isinstance(username, str)
        or not username.strip()
        or not isinstance(encoded_password, str)
    ):
        raise ValueError("invalid_pending_registration")
    username = username.strip()
    username_owner = session.query(UserAccount).filter(
        UserAccount.tenant_id == account.tenant_id,
        UserAccount.username == username,
        UserAccount.id != account.id,
    ).first()
    if username_owner is not None:
        raise ValueError("username_already_exists")

    _store_password_credential_hash(
        session,
        account,
        encoded_password,
        "verified registration update",
    )
    account.username = username
    pending_roles = pending_registration.get("roles")
    if pending_roles is not None:
        if not isinstance(pending_roles, list):
            raise ValueError("invalid_pending_registration")
        account.roles = AuthRBAC._normalize_roles_for_token(pending_roles)
        account.permissions = AuthRBAC._get_permissions_for_roles(account.roles)
    profile: Dict[str, Optional[str]] = {}
    for key in ("first_name", "last_name", "display_name", "phone"):
        value = pending_registration.get(key)
        if isinstance(value, str) and value.strip():
            profile[key] = value.strip()
    return profile


def _lock_auth_identity(session, namespace: str, value: str) -> None:
    """Serialize competing account creation/linking for one identity across API workers."""
    bind = session.get_bind()
    if bind.dialect.name != "postgresql":
        return
    identity_key = f"{namespace}:{value.strip().lower()}"
    lock_key = int.from_bytes(
        hashlib.sha256(identity_key.encode("utf-8")).digest()[:8],
        byteorder="big",
        signed=True,
    )
    session.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": lock_key},
    )


def _register_local_user(data: Dict[str, Any]) -> Dict[str, Any]:
    username = str(data.get("username") or "").strip()
    email = _normalize_registration_email(data.get("email"))
    password = data.get("password")
    if "tenant_id" in data:
        return {"error": "invalid_request", "message": "tenant_id is assigned by PesaGuard during account creation."}
    invitation_token = str(data.get("invitation_token") or "").strip()
    if invitation_token and not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", invitation_token):
        return {"error": "invalid_invitation", "message": "This invitation is invalid or expired."}
    tenant_id = ""
    first_name = str(data.get("first_name") or "").strip() or None
    last_name = str(data.get("last_name") or "").strip() or None
    display_name = str(data.get("display_name") or "").strip() or None
    phone = str(data.get("phone") or "").strip() or None

    if data.get("website") or data.get("company_website"):
        return {"status": "accepted"}
    if data.get("terms_accepted") is not True:
        return {
            "error": "terms_acceptance_required",
            "message": "Accept the Terms of Service and Privacy Policy to create an account.",
        }
    if not username or not email or not isinstance(password, str):
        return {"error": "invalid_request", "message": "username, email, and password are required."}
    policy_error = _password_policy_error(password)
    if policy_error:
        return {"error": "weak_password", "message": policy_error}
    if "@" not in email:
        return {"error": "invalid_email", "message": "A valid email address is required."}

    session = SessionLocal()
    try:
        lock_registration_email(session, email)
        registration_invitation = None
        if invitation_token:
            invitation_digest = hashlib.sha256(invitation_token.encode("utf-8")).hexdigest()
            registration_invitation = session.query(OrganizationInvitation).filter_by(
                token_digest=invitation_digest,
            ).with_for_update().first()
            invitation_expires_at = registration_invitation.expires_at if registration_invitation else None
            if invitation_expires_at is not None and invitation_expires_at.tzinfo is None:
                invitation_expires_at = invitation_expires_at.replace(tzinfo=timezone.utc)
            if (
                registration_invitation is None
                or registration_invitation.status != "pending"
                or invitation_expires_at is None
                or invitation_expires_at <= _now_utc()
                or not hmac.compare_digest(registration_invitation.email, email)
            ):
                return {"error": "invalid_invitation", "message": "This invitation is invalid or expired."}
            organization_exists = session.query(Organization.id).filter_by(
                id=registration_invitation.organization_id,
                tenant_id=registration_invitation.tenant_id,
            ).first()
            if organization_exists is None:
                return {"error": "invalid_invitation", "message": "This invitation is invalid or expired."}
        initial_role = "owner" if registration_invitation is None else "auditor"
        if registration_invitation is not None:
            invited_role = AuthRBAC.normalize_role_name(registration_invitation.role)
            if invited_role is None or invited_role == "super-admin":
                return {"error": "invalid_invitation_role", "message": "This invitation role is not supported."}
            if registration_invitation.tenant_id != "default":
                initial_role = invited_role
        email_matches = session.query(UserAccount).filter(
            or_(
                UserAccount.canonical_email == email,
                func.lower(func.trim(UserAccount.email)) == email,
            )
        ).with_for_update().limit(2).all()
        if len(email_matches) > 1:
            return {
                "error": "account_ambiguous",
                "message": "This email is linked to multiple accounts. Sign in or contact support.",
            }
        existing = email_matches[0] if email_matches else None
        if registration_invitation is not None:
            if existing is not None and existing.tenant_id != registration_invitation.tenant_id:
                return {
                    "error": "account_tenant_mismatch",
                    "message": "This email already has an account in another workspace. Sign in to that account to continue.",
                }
            tenant_id = registration_invitation.tenant_id
        else:
            tenant_id = existing.tenant_id if existing is not None else new_account_tenant_id(session)
        if existing is not None:
            tenant_id = existing.tenant_id
            existing_attributes = dict(existing.attributes or {})
            if bool(existing_attributes.get("email_verified", False)):
                _registration_audit(session, existing, "registration.duplicate", "denied")
                session.commit()
                return {
                    "error": "EMAIL_ALREADY_VERIFIED",
                    "message": "An account with this email already exists. Sign in to continue or reset your password.",
                }
            if existing.status not in {"pending_verification", "active"}:
                _registration_audit(session, existing, "registration.duplicate", "denied")
                session.commit()
                return {
                    "error": "account_unavailable",
                    "message": "This account cannot be resumed through registration. Sign in or contact support.",
                }
            username_owner = session.query(UserAccount).filter(
                UserAccount.tenant_id == tenant_id,
                UserAccount.username == username,
                UserAccount.id != existing.id,
            ).first()
            if username_owner is not None:
                session.commit()
                return {
                    "error": "username_already_exists",
                    "message": "That username is already in use. Choose another username.",
                }

            pending_registration = {
                "username": username,
                "password_hash": _argon2_hash_password(password),
                "first_name": first_name,
                "last_name": last_name,
                "display_name": display_name,
                "phone": phone,
                **({"roles": [initial_role]} if registration_invitation is not None and registration_invitation.tenant_id != "default" else {}),
            }
            existing_attributes["registration_terms_accepted"] = True
            existing_attributes["registration_terms_accepted_at"] = _now_utc().isoformat()
            existing.attributes = existing_attributes
            try:
                verification_token = _create_email_verification_state(
                    session,
                    existing,
                    pending_registration=pending_registration,
                )
            except OtpRateLimited as exc:
                if exc.reason != "resend_cooldown":
                    session.rollback()
                    return {
                        "error": "otp_rate_limited",
                        "message": "Too many verification requests. Please try again later.",
                        "retry_after_seconds": exc.retry_after_seconds,
                    }
                challenge = session.query(CommunicationOtpChallenge).filter_by(
                    tenant_id=tenant_id,
                    recipient=email,
                    purpose="email_verification",
                    consumed_at=None,
                ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
                if challenge is None or _is_expired(challenge.expires_at):
                    session.rollback()
                    return {
                        "error": "otp_rate_limited",
                        "message": "A verification code cannot be issued yet. Please try again shortly.",
                        "retry_after_seconds": exc.retry_after_seconds,
                    }
                _registration_audit(session, existing, "registration.verification_resumed")
                context = dict(challenge.context_json or {})
                delivery_status = "SENT" if context.get("delivery_status") == "SENT" else "FAILED"
                session.commit()
                return {
                    "status": "unverified_account_resumed",
                    "delivery_status": delivery_status,
                    "cooldown_seconds": exc.retry_after_seconds if delivery_status == "SENT" else 0,
                    "verification_session_id": challenge.id,
                    "tenant_id": tenant_id,
                }

            challenge = session.query(CommunicationOtpChallenge).filter_by(
                tenant_id=tenant_id,
                recipient=email,
                purpose="email_verification",
                consumed_at=None,
            ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
            if challenge is None:
                raise RuntimeError("Email verification challenge was not persisted.")
            _registration_audit(session, existing, "registration.verification_resumed")
            session.commit()
            delivery_result = _deliver_verification_email(
                existing.tenant_id, existing.id, existing.email, verification_token, is_resend=True,
            )
            delivered = delivery_result.ok
            result = {
                "status": "unverified_account_resumed",
                "delivery_status": "SENT" if delivered else "FAILED",
                "cooldown_seconds": 60 if delivered else 0,
                "provider": getattr(delivery_result, "provider", "unknown") if delivered else "none",
                "fallback_used": bool(getattr(delivery_result, "fallback_used", False)),
                "verification_session_id": challenge.id,
                "tenant_id": existing.tenant_id,
                **({"error_reason": delivery_result.error_reason or delivery_result.error_code} if not delivered else {}),
            }
            if _allow_test_verification_tokens():
                result["verification_token"] = verification_token
            return result

        if registration_invitation is None and not allow_legacy_registration_in_test_context():
            return {
                "error": "invitation_required",
                "message": "Request organization access and use the invitation sent after approval.",
            }

        username_owner = session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            username=username,
        ).first()
        if username_owner is not None:
            return {
                "error": "username_already_exists",
                "message": "That username is already in use. Choose another username.",
            }

        user_id = f"user_{uuid.uuid4().hex[:12]}"
        roles = [initial_role]
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=username,
            email=email,
            password_hash=None,
            # nosec B106: this is a placeholder algorithm label for non-password identity data, not a credential secret.
            password_salt="argon2id",
            roles=roles,
            permissions=AuthRBAC._get_permissions_for_roles(roles),
            attributes={
                "email_verified": False,
                "onboarding_completed": False,
                "registration_terms_accepted": True,
                "registration_terms_accepted_at": _now_utc().isoformat(),
                "failed_login_count": 0,
                "password_expires_at": (_now_utc() + timedelta(days=int(os.getenv("PESAGUARD_PASSWORD_EXPIRY_DAYS", "90")))).isoformat(),
            },
            mfa_enabled=False,
            status="pending_verification",
        )
        session.add(account)
        session.flush()
        _rotate_password_credential(session, account, password, "initial credential")
        verification_token = _create_email_verification_state(session, account)
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
            consumed_at=None,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            raise RuntimeError("Email verification challenge was not persisted.")
        _upsert_user_identity(
            session,
            account,
            email_verified=False,
            first_name=first_name,
            last_name=last_name,
            display_name=display_name,
            phone=phone,
        )
        _registration_audit(session, account, "registration.created")
        session.commit()
        delivery_result = _deliver_verification_email(
            account.tenant_id, account.id, account.email, verification_token,
        )
        delivered = delivery_result.ok
        result = {
            "status": "new_registration",
            "delivery_status": "SENT" if delivered else "FAILED",
            "cooldown_seconds": 60 if delivered else 0,
            "verification_session_id": challenge.id,
            "provider": getattr(delivery_result, "provider", "unknown") if delivered else "none",
            "fallback_used": bool(getattr(delivery_result, "fallback_used", False)),
            **({"error_reason": delivery_result.error_reason or delivery_result.error_code} if not delivered else {}),
            "user": {
                "id": account.id,
                "username": account.username,
                "email": account.email,
                "tenant_id": account.tenant_id,
                "roles": account.roles,
                "status": account.status,
            },
        }
        if _allow_test_verification_tokens():
            result["verification_token"] = verification_token
        return result
    except Exception:
        session.rollback()
        logger.exception("Local user registration failed")
        return {"error": "registration_failed", "message": "User registration failed due to an internal error."}
    finally:
        session.close()


def _login_protection_int(name: str, default: int, *, maximum: int = 1_000_000) -> int:
    """Read bounded integer login controls without accepting unsafe values."""
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        logger.error("Invalid integer value for %s; using the safe default", name)
        return default
    if not 1 <= value <= maximum:
        logger.error("Out-of-range value for %s; using the safe default", name)
        return default
    return value


def _parse_lockout_deadline(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def _check_account_lockout(user_record: UserAccount) -> Optional[datetime]:
    """Read and automatically clear expired lockouts using a row-locked database update."""
    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).with_for_update().first()
        if stored is None:
            return None
        attrs = dict(stored.attributes or {})
        now = _now_utc()
        lock_deadline = _parse_lockout_deadline(attrs.get("locked_until"))
        if lock_deadline is not None and lock_deadline > now:
            user_record.attributes = attrs
            user_record.status = stored.status
            return lock_deadline

        malformed_lock = bool(attrs.get("locked_until")) and lock_deadline is None
        if malformed_lock and stored.status == "locked":
            lock_deadline = now + timedelta(
                minutes=_login_protection_int("PESAGUARD_ACCOUNT_LOCKOUT_MINUTES", 15, maximum=1440)
            )
            attrs["locked_until"] = lock_deadline.isoformat()
            stored.attributes = attrs
            _upsert_user_identity(session, stored)
            session.commit()
            user_record.attributes = attrs
            user_record.status = stored.status
            return lock_deadline

        if attrs.get("locked_until") or stored.status == "locked":
            attrs.pop("locked_until", None)
            attrs.pop("failed_login_count", None)
            attrs.pop("failed_login_window_started_at", None)
            attrs.pop("next_login_allowed_at", None)
            attrs.pop("last_failed_login_at", None)
            stored.attributes = attrs
            if stored.status == "locked":
                stored.status = "active"
            _upsert_user_identity(session, stored)
            session.commit()
        user_record.attributes = dict(stored.attributes or {})
        user_record.status = stored.status
        return None
    finally:
        session.close()


def _account_login_retry_after(user_record: UserAccount) -> int:
    with SessionLocal() as session:
        stored = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).with_for_update().first()
        if stored is None:
            return 0
        attrs = dict(stored.attributes or {})
        user_record.attributes = attrs
    deadline = _parse_lockout_deadline(attrs.get("next_login_allowed_at"))
    if deadline is None:
        return 0
    return max(0, math.ceil((deadline - _now_utc()).total_seconds()))


_LOGIN_PROTECTION_LIMITERS = {
    "account": RateLimiter(default_max_per_minute=_login_protection_int("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", 5), fail_closed=True),
    "ip": RateLimiter(default_max_per_minute=_login_protection_int("PESAGUARD_LOGIN_IP_RATE_LIMIT", 5), fail_closed=True),
    "device": RateLimiter(default_max_per_minute=_login_protection_int("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", 5), fail_closed=True),
}


def _login_throttle_scope(scope: str, tenant_id: str, identifier: str) -> str:
    digest = hashlib.sha256(f"{scope}:{tenant_id}:{identifier}".encode("utf-8")).hexdigest()[:32]
    return f"login:{scope}:{tenant_id}:{digest}"


def _reset_account_login_throttle(tenant_id: str, user_id: str) -> None:
    client_id = _login_throttle_scope("account", tenant_id, user_id)
    _LOGIN_PROTECTION_LIMITERS["account"].reset(client_id, "login:account")

 
def _reserve_login_attempt(
    *,
    tenant_id: str,
    identifier: str,
    user_id: Optional[str],
    ip_address: Optional[str],
    device_id: Optional[str],
) -> Dict[str, Any]:
    """Reserve one login attempt across account, IP and device buckets.

    Run before password verification so challenge and unknown-account requests
    consume the same protection budget as invalid-password requests.
    """
    account_key = str(user_id or identifier or "unknown").strip().casefold()
    sources = {
        "account": account_key,
        "ip": (ip_address or "unknown").strip() or "unknown",
        "device": (device_id or "unknown").strip() or "unknown",
    }
    retry_after = 0
    limited_scopes: list[str] = []
    for scope, source in sources.items():
        limiter = _LOGIN_PROTECTION_LIMITERS[scope]
        limit = _login_protection_int(f"PESAGUARD_LOGIN_{scope.upper()}_RATE_LIMIT", 5)
        limiter.set_limits(limit)
        client_id = _login_throttle_scope(scope, tenant_id, source)
        try:
            allowed, status = limiter.is_allowed(client_id, f"login:{scope}")
        except RuntimeError:
            allowed, status = False, {"unavailable": True, "retry_after": 1}
        if status.get("unavailable"):
            return {"allowed": False, "unavailable": True, "retry_after": 1, "scope": scope}
        if not allowed:
            limited_scopes.append(scope)
            retry_after = max(retry_after, int(status.get("retry_after", 1) or 1))
    if limited_scopes:
        return {
            "allowed": False,
            "unavailable": False,
            "retry_after": max(1, retry_after),
            "scope": limited_scopes[0],
        }
    return {"allowed": True, "unavailable": False, "retry_after": 0, "scope": None}


def _record_login_failure(
    user_record: UserAccount,
    *,
    tenant_id: Optional[str] = None,
    identifier: Optional[str] = None,
    ip_address: Optional[str] = None,
    device_id: Optional[str] = None,
    persist_account: bool = True,
) -> Dict[str, Any]:
    """Record a failed login and progressive lockout state.

    The pre-authentication reservation enforces shared account/IP/device rate
    limits before credential verification.
    """
    tenant_key = str(tenant_id or user_record.tenant_id or "default").strip() or "default"
    ip_key = (ip_address or "unknown").strip() or "unknown"
    device_key = (device_id or "unknown").strip() or "unknown"
    account_key = (
        str(user_record.id) if persist_account else str(identifier or "unknown").strip().casefold()
    )
    detection_window = _login_protection_int("PESAGUARD_LOGIN_DETECTION_WINDOW_SECONDS", 600, maximum=86_400)
    stuffing_threshold = _login_protection_int("PESAGUARD_LOGIN_STUFFING_ACCOUNT_THRESHOLD", 5, maximum=10_000)
    account_fingerprint = hashlib.sha256(account_key.encode("utf-8")).hexdigest()
    distinct_accounts: Dict[str, int] = {}
    try:
        for scope, source in (("ip", ip_key), ("device", device_key)):
            client_id = _login_throttle_scope(scope, tenant_key, source)
            distinct_accounts[scope] = _LOGIN_PROTECTION_LIMITERS[scope].record_distinct(
                client_id,
                f"login:{scope}:identifiers",
                account_fingerprint,
                detection_window,
            )
    except RuntimeError:
        return {
            "locked": False,
            "failed_login_count": 0,
            "retry_after": 1,
            "throttle_reason": "distributed_limiter",
            "account_locked": False,
            "limiter_unavailable": True,
        }

    account_locked = False
    count = 0
    locked_until = None
    failure_window = _login_protection_int("PESAGUARD_LOGIN_FAILURE_WINDOW_MINUTES", 15, maximum=1440)
    failure_threshold = _login_protection_int("PESAGUARD_LOGIN_FAILURE_LIMIT", 5, maximum=1000)
    base_lockout = _login_protection_int("PESAGUARD_ACCOUNT_LOCKOUT_MINUTES", 15, maximum=1440)
    max_lockout = _login_protection_int("PESAGUARD_ACCOUNT_LOCKOUT_MAX_MINUTES", 240, maximum=10_080)
    base_delay = _login_protection_int("PESAGUARD_LOGIN_PROGRESSIVE_DELAY_BASE_SECONDS", 1, maximum=60)
    max_delay = _login_protection_int("PESAGUARD_LOGIN_PROGRESSIVE_DELAY_MAX_SECONDS", 30, maximum=600)
    escalation_reset_hours = _login_protection_int("PESAGUARD_ACCOUNT_LOCKOUT_ESCALATION_RESET_HOURS", 24, maximum=8760)
    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).with_for_update().first() if persist_account else None
        if stored is not None:
            attrs = dict(stored.attributes or {})
            now = _now_utc()
            window_started = _parse_lockout_deadline(attrs.get("failed_login_window_started_at"))
            if window_started is None or now - window_started >= timedelta(minutes=failure_window):
                count = 0
                attrs["failed_login_window_started_at"] = now.isoformat()
            else:
                count = int(attrs.get("failed_login_count", 0) or 0)
            count += 1
            attrs["failed_login_count"] = count
            attrs["last_failed_login_at"] = now.isoformat()
            delay_seconds = min(max_delay, base_delay * (2 ** min(max(count - 1, 0), 16)))
            attrs["next_login_allowed_at"] = (now + timedelta(seconds=delay_seconds)).isoformat()
            if count >= failure_threshold:
                previous_lockout = _parse_lockout_deadline(attrs.get("last_lockout_at"))
                lockout_count = int(attrs.get("lockout_count", 0) or 0)
                if previous_lockout is None or now - previous_lockout >= timedelta(hours=escalation_reset_hours):
                    lockout_count = 0
                duration = min(max_lockout, base_lockout * (2 ** min(lockout_count, 16)))
                locked_until = now + timedelta(minutes=duration)
                attrs["lockout_count"] = lockout_count + 1
                attrs["last_lockout_at"] = now.isoformat()
                attrs["locked_until"] = locked_until.isoformat()
                stored.status = "locked"
                account_locked = True
            stored.attributes = attrs
            if account_locked:
                _upsert_user_identity(session, stored)
            session.commit()
            user_record.attributes = attrs
            user_record.status = stored.status
        else:
            count = 1
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

    throttle_reason = None
    retry_after = int((locked_until - _now_utc()).total_seconds()) if locked_until else 0
    if not locked_until and stored is not None:
        retry_after = max(retry_after, delay_seconds)
    return {
        "locked": account_locked,
        "failed_login_count": count,
        "retry_after": retry_after,
        "throttle_reason": throttle_reason,
        "account_locked": account_locked,
        "credential_stuffing_detected": any(
            value >= stuffing_threshold for value in distinct_accounts.values()
        ),
        "brute_force_detected": account_locked,
        "distinct_account_counts": distinct_accounts,
        "progressive_delay_seconds": delay_seconds if stored is not None else 0,
    }


def _clear_login_failures(user_record: UserAccount) -> None:
    attrs = dict(user_record.attributes or {})
    attrs["failed_login_count"] = 0
    attrs.pop("locked_until", None)
    attrs.pop("failed_login_window_started_at", None)
    attrs.pop("next_login_allowed_at", None)
    attrs.pop("last_failed_login_at", None)
    attrs.pop("lockout_count", None)
    attrs.pop("last_lockout_at", None)
    user_record.attributes = attrs


def _password_is_expired(user_record: UserAccount) -> bool:
    """Return whether the account password has passed its resolved policy."""
    expired, _, _, _ = _password_expiration_state(user_record)
    return expired


def _password_policy_for_account(user_record: UserAccount) -> Dict[str, Any]:
    """Resolve tenant, organization, platform, and legacy environment policy."""
    fallback_age = int(os.getenv("PESAGUARD_PASSWORD_EXPIRY_DAYS", "90"))
    policy = {
        "enabled": True,
        "max_age_days": fallback_age,
        "privileged_max_age_days": None,
        "notify_before_days": 14,
        "force_change": True,
        "source": "environment",
    }
    with SessionLocal() as session:
        credential = _active_password_credential(session, user_record.id, user_record.tenant_id)
        scopes = [("tenant", user_record.tenant_id)]
        memberships = session.query(OrganizationMembership).filter_by(
            user_id=user_record.id,
            tenant_id=user_record.tenant_id,
            active=True,
        ).all()
        scopes.extend(("organization", membership.organization_id) for membership in memberships)
        tenant = session.get(TenantRecord, user_record.tenant_id)
        if tenant is not None:
            scopes.append(("platform", tenant.platform_id))
        records = session.query(PasswordPolicy).filter(
            PasswordPolicy.scope_type.in_([scope_type for scope_type, _ in scopes]),
            PasswordPolicy.scope_id.in_([scope_id for _, scope_id in scopes]),
        ).all()
        priority = {"tenant": 0, "organization": 1, "platform": 2}
        records.sort(key=lambda row: priority.get(row.scope_type, 99))
        if records:
            selected = records[0]
            policy.update({
                "enabled": selected.enabled,
                "max_age_days": selected.max_age_days,
                "privileged_max_age_days": selected.privileged_max_age_days,
                "notify_before_days": selected.notify_before_days,
                "force_change": selected.force_change,
                "source": f"{selected.scope_type}:{selected.scope_id}",
            })
        return policy


def _password_expiration_state(user_record: UserAccount) -> tuple[bool, bool, Optional[datetime], bool]:
    """Return expired, should-notify, expiry timestamp, and force-change state."""
    with SessionLocal() as session:
        credential = _active_password_credential(session, user_record.id, user_record.tenant_id)
        if credential is None:
            return False, False, None, False
        policy = _password_policy_for_account(user_record)
        if not policy["enabled"] or policy["max_age_days"] is None:
            return False, False, None, bool(policy["force_change"])
        privileged = bool({AuthRBAC.normalize_role_name(role) for role in (user_record.roles or [])}.intersection({"owner", "super-admin"}))
        max_age = policy["privileged_max_age_days"] if privileged and policy["privileged_max_age_days"] is not None else policy["max_age_days"]
        changed_at = credential.changed_at or credential.created_at
        if changed_at.tzinfo is None:
            changed_at = changed_at.replace(tzinfo=timezone.utc)
        expires_at = changed_at + timedelta(days=max(0, int(max_age)))
        if policy["source"] == "environment" and credential.expires_at is not None:
            credential_expiry = credential.expires_at
            if credential_expiry.tzinfo is None:
                credential_expiry = credential_expiry.replace(tzinfo=timezone.utc)
            expires_at = min(expires_at, credential_expiry)
        expired = expires_at <= _now_utc()
        notify_at = expires_at - timedelta(days=max(0, int(policy["notify_before_days"])))
        return expired, (not expired and _now_utc() >= notify_at), expires_at, bool(policy["force_change"])


def _notify_password_expiration(user_record: UserAccount, expires_at: datetime) -> None:
    """Send at most one expiration notice per account per UTC day and persist delivery state."""
    if not user_record.email:
        return
    now = _now_utc()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    session = SessionLocal()
    try:
        already_sent = session.query(EmailNotification).filter(
            EmailNotification.tenant_id == user_record.tenant_id,
            EmailNotification.recipient_email == user_record.email,
            EmailNotification.report_type == "password_expiration",
            EmailNotification.created_at >= day_start,
        ).first()
        if already_sent is not None:
            return
        delivered = False
        error = None
        body = f"Your PesaGuard password expires on {expires_at.isoformat()}. Change it before expiration."
        subject = "PesaGuard password expiration notice"
        mail_result = send_account_notice_email(
            to=user_record.email,
            subject=subject,
            text=body,
            template_type="password_expiration",
            idempotency_key=f"password-expiration-{user_record.id}-{now.date().isoformat()}",
        )
        delivered, error = mail_result.ok, mail_result.error_code
        session.add(EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=user_record.tenant_id,
            recipient_email=user_record.email,
            report_type="password_expiration",
            subject="PesaGuard password expiration notice",
            status="sent" if delivered else "failed",
            error_message=error,
            sent_at=now if delivered else None,
            created_at=now,
        ))
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("Password expiration notification failed for user %s", user_record.id)
    finally:
        session.close()


_DEFAULT_MFA_POLICY = {
    "allowed_factors": ["totp", "webauthn"],
    "required_for_roles": ["owner", "super-admin"],
    "email_otp_for_login": False,
    "require_user_verification": True,
    "totp_clock_skew_steps": 1,
    "attempt_limit": 5,
    "lockout_seconds": 300,
    "challenge_ttl_seconds": 300,
    "recovery_code_count": 10,
}


def _normalize_mfa_policy(
    candidate: Dict[str, Any],
    tenant_id: Optional[str],
    *,
    strict: bool = False,
) -> Optional[Dict[str, Any]]:
    policy = dict(candidate)
    invalid = False
    factors = policy.get("allowed_factors")
    if not isinstance(factors, list) or any(value not in {"totp", "webauthn"} for value in factors):
        logger.warning("Invalid MFA allowed_factors policy; using defaults")
        invalid = True
        factors = _DEFAULT_MFA_POLICY["allowed_factors"]
    policy["allowed_factors"] = sorted({
        value for value in factors if value in {"totp", "webauthn"}
    })
    if not policy["allowed_factors"]:
        logger.warning("MFA policy disabled all factors; restoring TOTP")
        invalid = True
        policy["allowed_factors"] = ["totp"]

    roles = policy.get("required_for_roles")
    if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles):
        logger.warning("Invalid MFA required_for_roles policy; using defaults")
        invalid = True
        roles = _DEFAULT_MFA_POLICY["required_for_roles"]
    policy["required_for_roles"] = sorted({
        AuthRBAC.normalize_role_name(role)
        for role in roles
        if isinstance(role, str) and AuthRBAC.normalize_role_name(role)
    } | set(_DEFAULT_MFA_POLICY["required_for_roles"]))
    for key, default, minimum, maximum in (
        ("totp_clock_skew_steps", 1, 0, 2),
        ("attempt_limit", 5, 1, 10),
        ("lockout_seconds", 300, 60, 3600),
        ("challenge_ttl_seconds", 300, 60, 600),
        ("recovery_code_count", 10, 5, 20),
    ):
        try:
            value = policy[key]
            if isinstance(value, bool):
                raise ValueError("boolean is not an integer control")
            value = int(value)
            if strict and not minimum <= value <= maximum:
                raise ValueError("integer control is out of range")
            policy[key] = min(maximum, max(minimum, value))
        except (KeyError, TypeError, ValueError, OverflowError):
            logger.warning("Invalid MFA policy value %s; using default", key)
            invalid = True
            policy[key] = default

    for key, default in (("require_user_verification", True), ("email_otp_for_login", False)):
        if not isinstance(policy.get(key), bool):
            logger.warning("Invalid MFA policy value %s; using default", key)
            invalid = True
            policy[key] = default
    if policy["email_otp_for_login"] and policy["required_for_roles"]:
        logger.error("Email OTP cannot satisfy privileged MFA; disabling it for tenant %s", tenant_id)
        policy["email_otp_for_login"] = False
        invalid = True
    return None if strict and invalid else policy


def _reject_nonstandard_json_constant(value: str) -> None:
    """Reject NaN and Infinity in environment-backed MFA policy JSON."""
    raise ValueError(f"non-standard JSON constant: {value}")


def _mfa_policy_for_tenant(tenant_id: Optional[str], session=None) -> Dict[str, Any]:
    """Resolve and bound environment-backed defaults and persisted tenant MFA policy."""
    policy = dict(_DEFAULT_MFA_POLICY)
    raw = os.getenv("PESAGUARD_MFA_POLICY", "").strip()
    if raw:
        try:
            configured = json.loads(raw, parse_constant=_reject_nonstandard_json_constant)
            if not isinstance(configured, dict):
                raise ValueError("expected a JSON object")
            policy.update(configured)
        except (TypeError, ValueError) as exc:
            logger.warning(
                "PESAGUARD_MFA_POLICY is malformed; using defaults "
                "(reason=%s, error_type=%s)",
                str(exc)[:160],
                type(exc).__name__,
            )

    if tenant_id:
        if session is None:
            with SessionLocal() as lookup_session:
                stored = lookup_session.query(MFAPolicy).filter_by(tenant_id=tenant_id).first()
        else:
            stored = session.query(MFAPolicy).filter_by(tenant_id=tenant_id).first()
        if stored is not None and isinstance(stored.policy, dict):
            policy.update(stored.policy)

    normalized = _normalize_mfa_policy(policy, tenant_id)
    if normalized is None:
        return dict(_DEFAULT_MFA_POLICY)
    return normalized


def _record_mfa_event(
    session,
    tenant_id: str,
    user_id: str,
    event_type: str,
    outcome: str,
    *,
    factor_id: Optional[str] = None,
    challenge_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    session.add(MFAEvent(
        id=f"mfa_event_{uuid.uuid4().hex}",
        tenant_id=tenant_id,
        user_id=user_id,
        factor_id=factor_id,
        challenge_id=challenge_id,
        event_type=event_type,
        outcome=outcome,
        details=details or {},
        created_at=_now_utc(),
    ))


def _mfa_is_required(user_record: UserAccount, session=None) -> bool:
    """Require factors only when tenant MFA enrollment enforcement is explicitly enabled."""
    policy = (
        _mfa_policy_for_tenant(user_record.tenant_id)
        if session is None
        else _mfa_policy_for_tenant(user_record.tenant_id, session=session)
    )
    roles = {AuthRBAC.normalize_role_name(role) for role in (user_record.roles or [])}
    enforced = os.getenv("PESAGUARD_MFA_ADMIN_ENFORCED", "0").strip().lower() in {"1", "true", "yes"}
    return enforced and bool(roles.intersection(policy["required_for_roles"]))


def _totp_code(secret: str, timestamp: Optional[int] = None) -> str:
    """Generate an RFC 6238 SHA-1 six-digit TOTP value."""
    normalized = "".join(str(secret).split()).upper()
    padded = normalized + "=" * (-len(normalized) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


def _matching_totp_counter(
    secret: str,
    code: str,
    *,
    clock_skew_steps: int = 1,
    timestamp: Optional[int] = None,
) -> Optional[int]:
    normalized_code = str(code or "").strip()
    if len(normalized_code) != 6 or not normalized_code.isdigit():
        return None
    current = int((timestamp if timestamp is not None else time.time()) // 30)
    for step in range(-clock_skew_steps, clock_skew_steps + 1):
        candidate = current + step
        if candidate >= 0 and hmac.compare_digest(_totp_code(secret, candidate * 30), normalized_code):
            return candidate
    return None


def _verify_totp(secret: str, code: str) -> bool:
    return _matching_totp_counter(secret, code) is not None


def _hash_recovery_code(code: str) -> str:
    pepper = os.getenv("JWT_SECRET_KEY", "").encode("utf-8")
    return hmac.new(pepper, code.encode("utf-8"), hashlib.sha256).hexdigest()


def _new_recovery_codes(count: int = 10) -> tuple[List[str], List[str]]:
    codes = [secrets.token_hex(8).upper() for _ in range(count)]
    return codes, [_hash_recovery_code(code) for code in codes]


def _verify_mfa_code(user_record: UserAccount, code: str) -> bool:
    """Consume a replay-safe TOTP counter or a one-time persisted recovery code."""
    policy = _mfa_policy_for_tenant(user_record.tenant_id)
    if not isinstance(code, str) or not code:
        return False
    session = SessionLocal()
    try:
        now = _now_utc()
        factors = []
        if "totp" in policy["allowed_factors"]:
            factors = session.query(MFAFactor).filter_by(
                tenant_id=user_record.tenant_id,
                user_id=user_record.id,
                factor_type="totp",
            ).filter(MFAFactor.status.in_(("active", "locked"))).with_for_update().all()
        for factor in factors:
            if factor.locked_until is not None:
                locked_until = factor.locked_until
                if locked_until.tzinfo is None:
                    locked_until = locked_until.replace(tzinfo=timezone.utc)
                if locked_until > now:
                    continue
                factor.status = "active"
                factor.locked_until = None
                factor.failed_attempts = 0

            counter = None
            try:
                if factor.secret_encrypted:
                    secret = str(decrypt_value(factor.secret_encrypted))
                    counter = _matching_totp_counter(
                        secret,
                        code,
                        clock_skew_steps=policy["totp_clock_skew_steps"],
                    )
            except (TypeError, ValueError, RuntimeError):
                logger.error("Unable to decrypt TOTP factor %s for account %s", factor.id, user_record.id, exc_info=True)

            if counter is not None and (
                factor.last_used_counter is None or counter > factor.last_used_counter
            ):
                factor.last_used_counter = counter
                factor.failed_attempts = 0
                factor.locked_until = None
                factor.status = "active"
                factor.last_used_at = now
                _record_mfa_event(
                    session,
                    user_record.tenant_id,
                    user_record.id,
                    "factor.totp.verified",
                    "success",
                    factor_id=factor.id,
                )
                session.commit()
                return True

            if counter is not None:
                event_type = "factor.totp.replay_rejected"
            else:
                event_type = "factor.totp.verification_failed"
            factor.failed_attempts = int(factor.failed_attempts or 0) + 1
            if factor.failed_attempts >= policy["attempt_limit"]:
                factor.status = "locked"
                factor.locked_until = now + timedelta(seconds=policy["lockout_seconds"])
                event_type = "factor.totp.locked"
            _record_mfa_event(
                session,
                user_record.tenant_id,
                user_record.id,
                event_type,
                "denied",
                factor_id=factor.id,
                details={"attempts": factor.failed_attempts},
            )

        recovery_hash = _hash_recovery_code(code.strip())
        recovery = session.query(MFARecovery).filter_by(
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
            code_hash=recovery_hash,
            used_at=None,
        ).with_for_update().first()
        if recovery is not None:
            recovery.used_at = now
            _record_mfa_event(
                session,
                user_record.tenant_id,
                user_record.id,
                "recovery_code.consumed",
                "success",
                details={"recovery_code_id": recovery.id},
            )
            session.commit()
            return True

        _record_mfa_event(
            session,
            user_record.tenant_id,
            user_record.id,
            "verification.failed",
            "denied",
        )
        session.commit()
        return False
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _revoke_user_sessions(
    user_id: str,
    tenant_id: str,
    reason: str,
    *,
    exclude_session_id: str | None = None,
) -> None:
    session_ids: List[str] = []
    session = SessionLocal()
    try:
        query = session.query(UserSession.id).filter(
            UserSession.user_id == user_id,
            UserSession.tenant_id == tenant_id,
            UserSession.active.is_(True),
        )
        if exclude_session_id:
            query = query.filter(UserSession.id != exclude_session_id)
        session_ids = [row.id for row in query.all()]
        if session_ids:
            session.query(UserSession).filter(UserSession.id.in_(session_ids)).update(
                {UserSession.active: False, UserSession.revoked_at: _now_utc()},
                synchronize_session=False,
            )
            session.commit()
    finally:
        session.close()
    for session_id in session_ids:
        AuthRBAC.revoke_session_tokens(session_id, reason=reason)


def _issue_refresh_and_access_tokens(
    user_record: UserAccount,
    device_id: Optional[str] = None,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
    *,
    database_session=None,
):
    session_id = _new_session_id()
    roles = list(user_record.roles or []) or ["auditor"]
    attrs = dict(user_record.attributes or {})
    organization_id = str(attrs.get("organization_id") or "").strip() or None
    email_verified = bool(attrs.get("email_verified", False))
    onboarding_completed = bool(attrs.get("onboarding_completed", False))
    access_token = AuthRBAC.generate_token(
        user_id=user_record.id,
        username=user_record.username,
        tenant_id=user_record.tenant_id,
        roles=roles,
        session_id=session_id,
        organization_id=organization_id,
        email_verified=email_verified,
        onboarding_completed=onboarding_completed,
        database_session=database_session,
    )
    refresh_token = AuthRBAC.generate_refresh_token(
        user_id=user_record.id,
        username=user_record.username,
        tenant_id=user_record.tenant_id,
        roles=roles,
        session_id=session_id,
        organization_id=organization_id,
        device_id=device_id,
        user_agent=user_agent,
        ip_address=ip_address,
        email_verified=email_verified,
        onboarding_completed=onboarding_completed,
        database_session=database_session,
    )
    return access_token, refresh_token, session_id


def _create_session_record(
    user_record: UserAccount,
    session_id: str,
    device_id: Optional[str],
    user_agent: Optional[str],
    ip_address: Optional[str],
    *,
    organization_id: Optional[str] = None,
    authentication_method: str = "password",
    mfa_verified: bool = False,
    location_info: Optional[Dict[str, Any]] = None,
    risk_result: Optional[Dict[str, Any]] = None,
    database_session=None,
) -> None:
    now = _now_utc()
    attributes = dict(user_record.attributes or {})
    organization_id = organization_id or str(attributes.get("organization_id") or "").strip() or None
    owns_database_session = database_session is None
    session = database_session or SessionLocal()
    try:
        device = None
        if device_id:
            device = _upsert_device_identity(
                session,
                user_record,
                device_id,
                user_agent,
                ip_address,
                now,
                risk_result or {},
            )
            if device.revoked_at is not None:
                raise ValueError("revoked device cannot create a new session")
        trusted_device = bool(
            device
            and device.trusted
            and device.trusted_expires_at
            and not _is_expired(device.trusted_expires_at)
        )
        add_user_session(
            session,
            user_record,
            now=now,
            session_id=session_id,
            device_id=device_id,
            user_agent=user_agent,
            ip_address=ip_address,
            organization_id=organization_id,
            authentication_method=authentication_method,
            mfa_verified=mfa_verified,
            location_info=location_info,
            risk_result=risk_result or {},
            trusted_device=trusted_device,
        )
        if owns_database_session:
            session.commit()
    finally:
        if owns_database_session:
            session.close()


def _record_auth_risk_metrics(result: Dict[str, Any]) -> None:
    try:
        from metrics import record_auth_risk_decision
        record_auth_risk_decision(
            str(result.get("risk_level", "unknown")),
            str(result.get("action", "unknown")),
            result.get("signals", {}),
        )
    except Exception:
        logger.warning("Unable to record authentication risk decision metrics", exc_info=True)


def _assess_login_risk(
    user_record: UserAccount,
    device_id: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
    location: Dict[str, Any],
) -> tuple[Dict[str, Any], bool]:
    """Assess persisted identity, location, time, failure, and compromise signals."""
    now = _now_utc()
    policy = _auth_risk_policy_for_tenant(user_record.tenant_id)
    attrs = dict(user_record.attributes or {})
    with SessionLocal() as session:
        device = session.query(DeviceIdentity).filter_by(
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
            device_id=device_id,
        ).first()
        if device is not None and device.revoked_at is not None:
            result = {"risk_level": "high", "action": "block", "risk_score": 1.0, "signals": {"revoked_device": True}}
            _record_auth_risk_metrics(result)
            return result, True

        recent_sessions = session.query(UserSession).filter(
            UserSession.tenant_id == user_record.tenant_id,
            UserSession.user_id == user_record.id,
        ).order_by(UserSession.last_activity_at.desc()).limit(100).all()

    known_countries = {
        str((row.location_info or {}).get("country", "")).upper()
        for row in recent_sessions
        if isinstance(row.location_info, dict) and row.location_info.get("country")
    }
    current_country = str(location.get("country") or "").upper()
    signals: Dict[str, bool] = {
        "new_device": device is None,
        "new_location": bool(current_country and known_countries and current_country not in known_countries),
        "multiple_failed_attempts": int(attrs.get("failed_login_count", 0) or 0) >= _login_protection_int(
            "PESAGUARD_RISK_FAILED_ATTEMPT_THRESHOLD",
            3,
            maximum=1000,
        ),
        "credential_compromise": bool(attrs.get("credential_compromised") or attrs.get("credential_compromise_indicators")),
        "high_risk_session": bool(device and (device.risk_metadata or {}).get("last_risk_level") == "high"),
        "privileged_operation": False,
    }

    suspicious_ip_values = set(str(value).strip() for value in policy.get("compromised_ip_addresses", []) if value)
    suspicious_ip = (ip_address or "") in suspicious_ip_values
    try:
        client_ip = ipaddress.ip_address(ip_address) if ip_address else None
    except ValueError:
        client_ip = None
    if client_ip:
        for cidr in policy.get("suspicious_ip_cidrs", []):
            try:
                if client_ip in ipaddress.ip_network(str(cidr), strict=False):
                    suspicious_ip = True
                    break
            except ValueError:
                logger.warning("Ignoring invalid suspicious IP network in risk policy")
    signals["suspicious_ip"] = suspicious_ip

    if location.get("latitude") is not None and location.get("longitude") is not None:
        for prior in recent_sessions:
            prior_location = prior.location_info if isinstance(prior.location_info, dict) else {}
            distance = _distance_km(prior_location, location)
            if distance is None:
                continue
            prior_time = prior.last_activity_at or prior.issued_at
            if prior_time and prior_time.tzinfo is None:
                prior_time = prior_time.replace(tzinfo=timezone.utc)
            elapsed_hours = max(0.01, (now - prior_time).total_seconds() / 3600) if prior_time else 0
            if elapsed_hours <= 24 and distance / elapsed_hours >= float(policy.get("impossible_travel_minimum_speed_kmh", 900)):
                signals["impossible_travel"] = True
                break

    samples = []
    for row in recent_sessions:
        timestamp = row.last_activity_at or row.issued_at
        if timestamp and timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        if timestamp and (now - timestamp).days <= 30:
            samples.append(timestamp.hour + timestamp.minute / 60)
    min_samples = max(1, int(policy.get("unusual_login_minimum_samples", 5)))
    if len(samples) >= min_samples:
        baseline_hour = sorted(samples)[len(samples) // 2]
        hour_distance = abs(now.hour + now.minute / 60 - baseline_hour)
        hour_distance = min(hour_distance, 24 - hour_distance)
        signals["unusual_login_time"] = hour_distance >= float(policy.get("unusual_login_hour_deviation", 6))

    result = _evaluate_session_risk(
        tenant_id=user_record.tenant_id,
        user_id=user_record.id,
        ip_address=ip_address,
        user_agent=user_agent,
        device_id=device_id,
        country=current_country or None,
        known_country=next(iter(known_countries), None),
        signals_override=signals,
        tenant_policy=policy,
    )
    _record_auth_risk_metrics(result)
    return result, False


def _validate_password(password: str) -> bool:
    return _password_policy_error(password) is None


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _get_user_account_by_email(email: str, tenant_id: Optional[str] = None) -> Optional[UserAccount]:
    normalized = (email or "").strip().lower()
    if not normalized:
        return None
    session = SessionLocal()
    try:
        query = session.query(UserAccount).filter(UserAccount.email == normalized)
        if tenant_id:
            query = query.filter(UserAccount.tenant_id == tenant_id)
        return query.order_by(UserAccount.created_at.desc()).first()
    finally:
        session.close()


def _get_user_account_by_username(username: str, tenant_id: Optional[str] = None) -> Optional[UserAccount]:
    normalized = (username or "").strip()
    if not normalized:
        return None
    session = SessionLocal()
    try:
        query = session.query(UserAccount).filter(UserAccount.username == normalized)
        if tenant_id:
            query = query.filter(UserAccount.tenant_id == tenant_id)
        return query.order_by(UserAccount.created_at.desc()).first()
    finally:
        session.close()


def _upsert_user_account_for_registration(username: str, email: str, tenant_id: str) -> Optional[UserAccount]:
    session = SessionLocal()
    try:
        existing = session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            (UserAccount.email == email.lower() if email else False) | (UserAccount.username == username),
        ).first()
        if existing is not None:
            return existing
        return None
    finally:
        session.close()


def _password_expires_at() -> datetime:
    days = int(os.getenv("PESAGUARD_PASSWORD_EXPIRY_DAYS", "90"))
    return _now_utc() + timedelta(days=max(1, days))


def _password_reset_token_payload(user_record: UserAccount) -> Optional[Dict[str, Any]]:
    attrs = dict(user_record.attributes or {})
    payload = attrs.get("password_reset")
    if not isinstance(payload, dict):
        return None
    return payload


def _email_verification_payload(user_record: UserAccount) -> Optional[Dict[str, Any]]:
    attrs = dict(user_record.attributes or {})
    payload = attrs.get("email_verification")
    if not isinstance(payload, dict):
        return None
    return payload


def _login_requires_verified_email(user_record: UserAccount) -> bool:
    attrs = dict(user_record.attributes or {})
    if attrs.get("email_verified") is not None:
        return bool(attrs.get("email_verified")) is False
    return user_record.status == "pending_verification"


def _account_allows_password_recovery(account: UserAccount) -> bool:
    if account.status in {"active", "locked"}:
        return True
    attributes = dict(account.attributes or {})
    return (
        account.status == "suspended"
        and attributes.get("security_recovery_required") is True
        and attributes.get("email_verified") is True
        and bool(str(account.email or "").strip())
    )


def _validated_recovery_reason(payload: dict[str, Any]) -> Optional[str]:
    reason = payload.get("reason")
    if not isinstance(reason, str):
        return None
    normalized = reason.strip()
    return normalized if 8 <= len(normalized) <= 512 else None


def _approve_user_password_reset(user_record: UserAccount, token: str) -> bool:
    payload = _password_reset_token_payload(user_record)
    if not payload:
        return False
    if payload.get("token") != token:
        return False
    expires_at = payload.get("expires_at")
    if isinstance(expires_at, str):
        try:
            expires_at_dt = datetime.fromisoformat(expires_at)
            if expires_at_dt.tzinfo is None:
                expires_at_dt = expires_at_dt.replace(tzinfo=timezone.utc)
            if expires_at_dt <= _now_utc():
                return False
        except ValueError:
            return False
    return True


def _authentication_audit(
    tenant_id: str,
    action: str,
    outcome: str,
    *,
    user_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    identifier: Optional[str] = None,
    reason: Optional[str] = None,
    authentication_method: Optional[str] = None,
) -> None:
    """Persist authentication telemetry without storing credentials or raw identifiers."""
    session = SessionLocal()
    try:
        normalized_outcome = outcome if outcome in {"denied", "failure", "partial", "success"} else "failure"
        details = {
            "identifier_hash": _password_reset_token_hash(identifier or ""),
            "reason": reason or "unspecified",
            "source_ip_hash": _password_reset_token_hash(get_client_ip(request) or ""),
        }
        session.add(ActionAuditEntry(
            tenant_id=str(tenant_id or "default"),
            actor=actor_id or user_id or "anonymous",
            actor_type="user" if actor_id or user_id else "anonymous",
            action=action,
            category="authentication",
            outcome=normalized_outcome,
            resource_type="user_identity" if user_id else "authentication",
            resource_id=user_id,
            actor_authentication_method=(
                authentication_method
                or ("password" if action.startswith("login") else None)
            ),
            details=details,
            idempotency_key=f"{action}:{uuid.uuid4().hex}",
        ))
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("Authentication audit persistence failed for action=%s", action)
    finally:
        session.close()
    if action in {
        "login.failed",
        "login.account_locked",
        "login.brute_force_detected",
        "login.credential_stuffing_detected",
        "login.suspicious",
        "login.account_unlocked",
        "password.reset.account_recovered",
        "login.risk_blocked",
        "login.risk_step_up_required",
    }:
        from metrics import record_security_event
        record_security_event()


def _load_auth_users() -> Dict[str, Dict[str, Any]]:
    """Load authorized user database from secure environment variables.

    In test and local-development execution, a small default user set is provided
    so authentication contracts remain stable without external configuration.
    """
    raw = os.getenv("PESAGUARD_AUTH_USERS_JSON", "")
    if raw:
        try:
            users = json.loads(raw)
            return {u["username"]: u for u in users if "username" in u}
        except (json.JSONDecodeError, TypeError, KeyError):
            logger.exception("PESAGUARD_AUTH_USERS_JSON payload is malformed.")
            return {}

    if runtime_environment() in {"test", "development"}:
        password = "password"
        salt_hex = hashlib.sha256(b"testuser-salt").hexdigest()
        password_hash_hex = _hash_password(password, salt_hex)
        return {
            "testuser": {
                "username": "testuser",
                "tenant_id": "test-tenant",
                "roles": ["owner"],
                "salt_hex": salt_hex,
                "password_hash_hex": password_hash_hex,
            }
        }

    logger.error("PESAGUARD_AUTH_USERS_JSON environment variable is not configured.")
    return {}


def _verify_credentials(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify user credentials in constant time to prevent timing attacks."""
    users = _load_auth_users()
    user = users.get(username)
    if not user:
        return None
    try:
        computed = _hash_password(password, user["salt_hex"])
    except (KeyError, ValueError):
        logger.exception("Malformed auth record for username=%s", username)
        return None

    if not hmac.compare_digest(computed, user.get("password_hash_hex", "")):
        return None
    return user


def _start_login_email_verification(account: UserAccount, next_path: str):
    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=account.id,
            tenant_id=account.tenant_id,
        ).with_for_update().first()
        if stored is None or not stored.email:
            return _api_error("user_not_found", "The account could not be verified.", 404)
        if bool((stored.attributes or {}).get("email_verified", False)):
            return _api_error("login_retry_required", "Sign in again to continue.", 409)

        try:
            verification_code = _create_email_verification_state(
                session,
                stored,
                next_path=next_path,
            )
        except OtpRateLimited as exc:
            challenge = session.query(CommunicationOtpChallenge).filter_by(
                tenant_id=stored.tenant_id,
                recipient=stored.email,
                purpose="email_verification",
                consumed_at=None,
            ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
            if (
                exc.reason == "resend_cooldown"
                and challenge is not None
                and not _is_expired(challenge.expires_at)
                and not (challenge.context_json or {}).get("delivery_failed")
            ):
                challenge_context = dict(challenge.context_json or {})
                challenge_context["next_path"] = next_path
                challenge.context_json = challenge_context
                delivery_status = "SENT" if challenge_context.get("delivery_status") == "SENT" else "FAILED"
                session.commit()
                return jsonify({
                    "error": "email_verification_required",
                    "message": "Your email isn't verified yet. Verify it to continue.",
                    "status": "LOGIN_REQUIRES_VERIFICATION",
                    "redirectTo": "/verify-email",
                    "maskedEmail": _mask_email(stored.email),
                    "tenant_id": stored.tenant_id,
                    "deliveryStatus": delivery_status,
                    "cooldownSeconds": exc.retry_after_seconds if delivery_status == "SENT" else 0,
                    "verification_session_id": challenge.id,
                }), 403
            session.rollback()
            return jsonify({
                "error": "otp_rate_limited",
                "message": "Too many verification requests. Please try again later.",
                "retry_after_seconds": exc.retry_after_seconds,
            }), 429

        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=stored.tenant_id,
            recipient=stored.email,
            purpose="email_verification",
            consumed_at=None,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            raise RuntimeError("Email verification challenge was not persisted.")
        session.commit()
        delivery_result = _deliver_verification_email(
            stored.tenant_id,
            stored.id,
            stored.email,
            verification_code,
            is_resend=True,
        )
        delivery_status = "SENT" if delivery_result.ok else "FAILED"
        return jsonify({
            "error": "email_verification_required",
            "message": "Your email isn't verified yet. Verify it to continue.",
            "status": "LOGIN_REQUIRES_VERIFICATION",
            "redirectTo": "/verify-email",
            "maskedEmail": _mask_email(stored.email),
            "tenant_id": stored.tenant_id,
            "deliveryStatus": delivery_status,
            "cooldownSeconds": 60 if delivery_result.ok else 0,
            "verification_session_id": challenge.id,
            **({
                "errorReason": delivery_result.error_reason or delivery_result.error_code
            } if not delivery_result.ok else {}),
        }), 403
    finally:
        session.close()


def _start_login_email_mfa_challenge(
    account: UserAccount,
    *,
    next_path: str,
    device_id: str,
    risk_result: dict[str, Any],
    authentication_method: str = "password+email_otp",
    welcome_required: bool = False,
) -> Response:
    if account.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT:
        return _api_error("mfa_required", "Use your enrolled authenticator or a recovery code.", 401)
    session = SessionLocal()
    try:
        latest_challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=account.tenant_id,
            recipient=account.email or "",
            purpose="login_mfa",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        allow_immediate_retry = bool(
            latest_challenge
            and (latest_challenge.context_json or {}).get("delivery_failed")
        )
        challenge, code = issue_otp(
            session,
            tenant_id=account.tenant_id,
            recipient=account.email or "",
            purpose="login_mfa",
            ip_address=get_client_ip(request),
            allow_immediate_retry=allow_immediate_retry,
            context={
                "user_id": account.id,
                "next_path": next_path,
                "device_id": device_id,
                "risk": risk_result,
                "authentication_method": authentication_method,
                "welcome_required": welcome_required,
            },
        )
        session.commit()
        delivered = send_login_security_otp_email(
            to=account.email or "",
            code=code,
            ip_address=get_client_ip(request) or "unknown",
            device=request.headers.get("User-Agent", "Unknown device")[:160],
            user_id=account.id,
            otp_window_id=challenge.id,
            expires_in_minutes=5,
        )
        if not delivered.ok:
            challenge.consumed_at = datetime.now(timezone.utc)
            challenge.context_json = {
                **(challenge.context_json or {}),
                "delivery_status": "FAILED",
                "delivery_failed": True,
            }
            session.commit()
            return _api_error(
                "login_email_delivery_failed",
                "We couldn't send a sign-in verification code. Please try again.",
                503,
            )
        challenge.context_json = {
            **(challenge.context_json or {}),
            "delivery_status": "SENT",
        }
        session.commit()
        resend_available_at = (
            challenge.last_sent_at or challenge.created_at
        ) + timedelta(seconds=60)
        response = jsonify({
            "error": "login_email_mfa_required",
            "message": "Additional verification is required to sign in.",
            "login_challenge_id": challenge.id,
            "login_challenge_tenant_id": account.tenant_id,
            "login_challenge_expires_at": challenge.expires_at.isoformat(),
            "login_challenge_resend_available_at": resend_available_at.isoformat(),
            "masked_login_email": _mask_email(account.email),
        })
        response.headers["Retry-After"] = "60"
        return response, 403
    except OtpRateLimited as exc:
        session.rollback()
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=account.tenant_id,
            recipient=account.email or "",
            purpose="login_mfa",
            consumed_at=None,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if exc.reason == "resend_cooldown" and challenge is not None:
            resend_at = (challenge.last_sent_at or challenge.created_at) + timedelta(seconds=60)
            return jsonify({
                "error": "login_email_mfa_required",
                "message": "Additional verification is required to sign in.",
                "login_challenge_id": challenge.id,
                "login_challenge_tenant_id": account.tenant_id,
                "login_challenge_expires_at": challenge.expires_at.isoformat(),
                "login_challenge_resend_available_at": resend_at.isoformat(),
                "masked_login_email": _mask_email(account.email),
            }), 403
        return jsonify({
            "error": "otp_rate_limited",
            "message": "Too many verification requests. Please try again later.",
            "retry_after": exc.retry_after_seconds,
        }), 429
    finally:
        session.close()


def _get_unique_login_account_by_email(
    email: str,
    tenant_id: Optional[str] = None,
) -> Optional[UserAccount]:
    normalized = (email or "").strip().lower()
    if not normalized:
        return None
    session = SessionLocal()
    try:
        query = session.query(UserAccount).filter(UserAccount.email == normalized)
        if tenant_id:
            query = query.filter(UserAccount.tenant_id == tenant_id)
        accounts = query.order_by(UserAccount.created_at.desc()).limit(2).all()
        return accounts[0] if len(accounts) == 1 else None
    finally:
        session.close()


def _login_account_status_failure(
    user_record: UserAccount,
    *,
    authentication_method: str,
) -> tuple[Response, int]:
    status = str(user_record.status or "").lower()
    if status in {"suspended", "deactivated"}:
        error_code = "account_suspended"
        message = "This account is suspended. Contact PesaGuard support for help."
        status_code = 403
    elif status in {"disabled", "inactive", "deletion_pending", "deleted"}:
        error_code = "account_disabled"
        message = "This account is disabled. Contact PesaGuard support for help."
        status_code = 403
    elif status == "locked":
        error_code = "account_locked"
        message = "This account is temporarily locked. Try again later or recover access."
        status_code = 423
    else:
        error_code = "invalid_credentials"
        message = "Invalid email or password."
        status_code = 401

    _authentication_audit(
        user_record.tenant_id,
        "login.failed",
        "denied",
        user_id=user_record.id,
        identifier=user_record.email,
        reason=error_code,
        authentication_method=authentication_method,
    )
    return jsonify({"error": error_code, "message": message}), status_code


@_idempotent_route("/auth/login", methods=["POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_login", fail_closed=True)
def login():
    """Authenticate users by email and issue secure signed session tokens."""
    if dev_auth_bypass_active_for_request():
        principal = dev_auth_bypass_principal()
        expires_in = 60 * 60
        now = int(time.time())
        claims = {
            "sub": principal.user_id,
            "user_id": principal.user_id,
            "username": principal.username,
            "tenant_id": principal.tenant_id,
            "roles": principal.roles,
            "permissions": principal.permissions,
            "scope": " ".join(principal.permissions),
            "email_verified": True,
            "onboarding_completed": True,
            "iat": now,
            "exp": now + expires_in,
        }

        def encode_untrusted_segment(value: dict[str, Any]) -> str:
            encoded = base64.urlsafe_b64encode(
                json.dumps(value, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            return encoded.rstrip("=")

        access_token = ".".join((
            encode_untrusted_segment({"alg": "none", "typ": "JWT"}),
            encode_untrusted_segment(claims),
            "dev-only",
        ))
        return jsonify({
            "token": access_token,
            "access_token": access_token,
            "token_type": "Bearer",
            "session_id": "dev-session",
            "user": {
                "id": principal.user_id,
                "username": principal.username,
                "tenant_id": principal.tenant_id,
                "roles": principal.roles,
                "permissions": principal.permissions,
                "email_verified": True,
                "onboarding_completed": True,
            },
            "user_id": principal.user_id,
            "username": principal.username,
            "tenant_id": principal.tenant_id,
            "tenant_name": "Local development",
            "email_verified": True,
            "onboarding_completed": True,
            "roles": principal.roles,
            "permissions": principal.permissions,
            "expires_in": expires_in,
            "device_id": "dev-device",
        }), 200

    data = request.json or {}
    email_value = data.get("email") if "email" in data else data.get("username")
    # Keep the legacy request field only as an email alias; usernames are no longer login identifiers.
    username = _normalize_registration_email(email_value)
    password = data.get("password")
    requested_tenant_id = str(data.get("tenant_id") or "").strip() or None
    tenant_id = requested_tenant_id or "default"
    supplied_device_id = data.get("device_id")
    # Keep a stable per-browser fallback when older clients do not yet send a
    # persisted device_id. A random UUID here would classify every login as a
    # brand-new device and generate misleading security notifications.
    device_fingerprint = "\\0".join((
        str(request.headers.get("User-Agent") or ""),
        str(request.headers.get("Sec-CH-UA") or ""),
        str(request.headers.get("Accept-Language") or ""),
    ))
    fallback_device_id = hashlib.sha256(device_fingerprint.encode("utf-8")).hexdigest()
    device_id = str(supplied_device_id or fallback_device_id).strip()
    if len(device_id) > 255 or not re.fullmatch(r"[A-Za-z0-9._:-]+", device_id):
        return jsonify({"error": "invalid_request", "message": "device_id has an invalid format."}), 400
    # Use the same stable device fingerprint for risk assessment and rate limiting.
    device_throttle_id = device_id
    location_info = _trusted_location_from_request()

    if runtime_environment() == "production" and not ENABLE_REDIS_RATE_LIMITING:
        _authentication_audit(tenant_id, "login.failed", "unavailable", identifier=str(username or ""), reason="distributed_rate_limiter_not_configured")
        return jsonify({
            "error": "rate_limiter_unavailable",
            "message": "Authentication is temporarily unavailable.",
            "retry_after": 1,
        }), 503

    if not username or not password:
        _authentication_audit(tenant_id, "login.failed", "failure", identifier=str(username or ""), reason="missing_credentials")
        return jsonify({"error": "invalid_credentials", "message": "Invalid email or password."}), 401

    user_record = _get_unique_login_account_by_email(username, requested_tenant_id)
    if user_record is not None:
        tenant_id = user_record.tenant_id

    attempt_state = _reserve_login_attempt(
        tenant_id=tenant_id,
        identifier=str(username),
        user_id=str(user_record.id) if user_record is not None else None,
        ip_address=get_client_ip(request),
        device_id=device_throttle_id,
    )
    if attempt_state.get("unavailable"):
        _authentication_audit(
            tenant_id, "login.failed", "unavailable",
            user_id=user_record.id if user_record is not None else None,
            identifier=str(username), reason="rate_limiter_unavailable",
        )
        response = jsonify({
            "error": "rate_limiter_unavailable",
            "message": "Authentication is temporarily unavailable.",
            "retry_after": attempt_state.get("retry_after", 1),
        })
        response.headers["Retry-After"] = "1"
        return response, 503
    if not attempt_state.get("allowed"):
        retry_after = max(1, int(attempt_state.get("retry_after", 1) or 1))
        _authentication_audit(
            tenant_id, "login.failed", "denied",
            user_id=user_record.id if user_record is not None else None,
            identifier=str(username),
            reason=f"rate_limited:{attempt_state.get('scope')}",
        )
        response = jsonify({
            "error": "rate_limit_exceeded",
            "message": "Too many login attempts. Please wait before trying again.",
            "retry_after": retry_after,
            "throttle_reason": attempt_state.get("scope"),
        })
        response.headers["Retry-After"] = str(retry_after)
        return response, 429

    if user_record is not None:
        lock_deadline = _check_account_lockout(user_record)
        if lock_deadline is not None:
            _authentication_audit(tenant_id, "login.failed", "denied", user_id=user_record.id, identifier=str(username), reason="account_locked")
            response = jsonify({
                "error": "account_locked",
                "message": "This account is temporarily locked. Try again later or recover access.",
                "locked_until": lock_deadline.isoformat(),
            })
            response.headers["Retry-After"] = str(max(1, math.ceil((lock_deadline - _now_utc()).total_seconds())))
            return response, 423

        if user_record.status in {
            "suspended",
            "disabled",
            "deactivated",
            "inactive",
            "deletion_pending",
            "deleted",
        }:
            valid, _legacy_password = _password_matches(user_record, password)
            if not valid:
                _authentication_audit(
                    tenant_id,
                    "login.failed",
                    "denied",
                    user_id=user_record.id,
                    identifier=str(username),
                    reason="invalid_credentials",
                )
                return jsonify({"error": "invalid_credentials", "message": "Invalid email or password."}), 401
            return _login_account_status_failure(user_record, authentication_method="password")

        progressive_retry = _account_login_retry_after(user_record)
        if progressive_retry:
            _authentication_audit(
                tenant_id,
                "login.failed",
                "denied",
                user_id=user_record.id,
                identifier=str(username),
                reason="progressive_backoff",
            )
            response = jsonify({
                "error": "rate_limit_exceeded",
                "message": "Too many failed attempts. Please retry after the stated delay.",
                "retry_after": progressive_retry,
                "throttle_reason": "account",
            })
            response.headers["Retry-After"] = str(progressive_retry)
            return response, 429

        password_expired, password_needs_notice, password_expires_at, force_password_change = _password_expiration_state(user_record)
        if password_needs_notice and password_expires_at is not None:
            _notify_password_expiration(user_record, password_expires_at)
        if password_expired and force_password_change:
            _authentication_audit(tenant_id, "login.failed", "denied", user_id=user_record.id, identifier=str(username), reason="password_expired")
            return jsonify({"error": "password_expired", "message": "Password expiration requires a password reset before login."}), 403

        valid, legacy_password = _password_matches(user_record, password)

        if not valid:
            if user_record.status != "active":
                return _login_account_status_failure(user_record, authentication_method="password")
            failure_state = _record_login_failure(
                user_record,
                tenant_id=tenant_id,
                identifier=str(username),
                ip_address=get_client_ip(request),
                device_id=device_throttle_id,
            )
            if failure_state.get("limiter_unavailable"):
                _authentication_audit(tenant_id, "login.failed", "unavailable", user_id=user_record.id, identifier=str(username), reason="rate_limiter_unavailable")
                return jsonify({"error": "rate_limiter_unavailable", "message": "Authentication is temporarily unavailable.", "retry_after": failure_state.get("retry_after", 1)}), 503
            if failure_state.get("credential_stuffing_detected"):
                _authentication_audit(
                    tenant_id,
                    "login.credential_stuffing_detected",
                    "denied",
                    user_id=user_record.id,
                    identifier=str(username),
                    reason="multiple_identifiers_from_shared_source",
                )
            if failure_state.get("brute_force_detected"):
                _authentication_audit(
                    tenant_id,
                    "login.brute_force_detected",
                    "denied",
                    user_id=user_record.id,
                    identifier=str(username),
                    reason=failure_state.get("throttle_reason") or "account_lockout_threshold",
                )
            if failure_state.get("account_locked"):
                _authentication_audit(
                    tenant_id,
                    "login.account_locked",
                    "denied",
                    user_id=user_record.id,
                    identifier=str(username),
                    reason="progressive_lockout_threshold",
                )
                response = jsonify({
                    "error": "account_locked",
                    "message": "Too many failed login attempts. Account locked temporarily.",
                    "retry_after": failure_state.get("retry_after", 0),
                    "locked_until": user_record.attributes.get("locked_until"),
                })
                response.headers["Retry-After"] = str(max(1, int(failure_state.get("retry_after", 1) or 1)))
                return response, 423
            _authentication_audit(tenant_id, "login.failed", "failure", user_id=user_record.id, identifier=str(username), reason="invalid_password")
            response = jsonify({"error": "invalid_credentials", "message": "Invalid email or password."})
            response.headers["Retry-After"] = str(max(1, int(failure_state.get("progressive_delay_seconds", 1) or 1)))
            return response, 401

        if user_record.status == "pending_verification" or not bool((user_record.attributes or {}).get("email_verified", False)):
            _authentication_audit(
                tenant_id,
                "login.verification_required",
                "success",
                user_id=user_record.id,
                identifier=str(username),
                reason="email_not_verified",
            )
            next_path = _validated_post_otp_path(data.get("next")) or "/onboarding"
            return _start_login_email_verification(user_record, next_path)

        risk_result, revoked_device = _assess_login_risk(
            user_record,
            device_id,
            get_client_ip(request),
            request.headers.get("User-Agent"),
            location_info,
        )
        _queue_suspicious_sign_in_alert(user_record, risk_result)
        if revoked_device or risk_result.get("action") in {"block", "review"}:
            _authentication_audit(
                tenant_id,
                "login.risk_blocked",
                "denied",
                user_id=user_record.id,
                identifier=str(username),
                reason="revoked_device" if revoked_device else f"risk_{risk_result.get('risk_level')}",
            )
            return jsonify({
                "error": "device_revoked" if revoked_device else "login_blocked_for_review",
                "message": "This sign-in cannot be completed. Contact your administrator or use account recovery.",
                "risk_level": "high",
            }), 403

        risk_requires_mfa = risk_result.get("action") == "require_mfa"
        if risk_requires_mfa and not user_record.mfa_enabled:
            _authentication_audit(
                tenant_id,
                "login.risk_step_up_required",
                "partial",
                user_id=user_record.id,
                identifier=str(username),
                reason="email_otp_step_up_required",
            )
        mfa_verified = False
        if user_record.mfa_enabled or risk_requires_mfa:
            mfa_code = data.get("mfa_code") or data.get("totp_code") or data.get("recovery_code")
            if not mfa_code:
                mfa_policy = _mfa_policy_for_tenant(user_record.tenant_id)
                if "webauthn" in mfa_policy["allowed_factors"]:
                    session = SessionLocal()
                    try:
                        webauthn_factors = session.query(MFAFactor).filter_by(
                            tenant_id=user_record.tenant_id,
                            user_id=user_record.id,
                            factor_type="webauthn",
                            status="active",
                        ).all()
                        if webauthn_factors:
                            try:
                                challenge, options = _start_webauthn_assertion(
                                    session,
                                    tenant_id=user_record.tenant_id,
                                    user_id=user_record.id,
                                    factors=webauthn_factors,
                                    challenge_type="webauthn_login",
                                    challenge_data={
                                        "device_id": device_id,
                                        "risk": risk_result,
                                        "authorization_version": int(user_record.authorization_version or 0),
                                    },
                                    policy=mfa_policy,
                                )
                            except (ValueError, RuntimeError) as exc:
                                logger.warning("WebAuthn login configuration rejected: %s", exc)
                                return jsonify({
                                    "error": "webauthn_unavailable",
                                    "message": "WebAuthn authentication is not configured for this origin.",
                                }), 503
                            session.commit()
                            return jsonify({
                                "status": "mfa_challenge_required",
                                "challenge_id": challenge.id,
                                "challenge_type": "webauthn",
                                "options": options,
                                "expires_in": mfa_policy["challenge_ttl_seconds"],
                            }), 202
                    finally:
                        session.close()
                next_path = _validated_post_otp_path(data.get("next")) or (
                    "/dashboard" if bool((user_record.attributes or {}).get("onboarding_completed", False)) else "/onboarding"
                )
                if user_record.email:
                    return _start_login_email_mfa_challenge(
                        user_record,
                        next_path=next_path,
                        device_id=device_id,
                        risk_result=risk_result,
                    )
                _authentication_audit(tenant_id, "login.failed", "denied", user_id=user_record.id, identifier=str(username), reason="mfa_required")
                return jsonify({
                    "error": "mfa_required",
                    "message": "An enrolled TOTP/recovery code or WebAuthn factor is required.",
                    "risk_level": risk_result["risk_level"],
                    "risk_score": risk_result["risk_score"],
                }), 401
            if not _verify_mfa_code(user_record, str(mfa_code)):
                _authentication_audit(
                    tenant_id,
                    "login.failed",
                    "failure",
                    user_id=user_record.id,
                    identifier=str(username),
                    reason="invalid_mfa",
                    authentication_method="password+mfa",
                )
                return jsonify({"error": "invalid_mfa", "message": "The MFA code is invalid."}), 401
            mfa_verified = True

        attrs = dict(user_record.attributes or {})
        _clear_login_failures(user_record)
        attrs = dict(user_record.attributes or {})
        user_record.status = "active"
        with SessionLocal() as session:
            db_user = session.get(UserAccount, user_record.id)
            if db_user is not None:
                if legacy_password:
                    _rotate_password_credential(session, db_user, password, "legacy hash upgrade")
                db_user.attributes = user_record.attributes
                db_user.status = user_record.status
                identity = _upsert_user_identity(session, db_user, email_verified=bool(user_record.attributes.get("email_verified", False)))
                identity.last_login_at = _now_utc()
                identity.last_activity_at = identity.last_login_at
                session.commit()

        access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
            user_record,
            device_id=device_id,
            user_agent=request.headers.get("User-Agent"),
            ip_address=get_client_ip(request),
        )
        _create_session_record(
            user_record,
            session_id,
            device_id,
            request.headers.get("User-Agent"),
            get_client_ip(request),
            authentication_method="password+mfa" if mfa_verified else "password",
            mfa_verified=mfa_verified,
            location_info=location_info,
            risk_result=risk_result,
        )
        _send_login_detected_alert(user_record, session_id)
        _authentication_audit(
            tenant_id,
            "login.succeeded",
            "success",
            user_id=user_record.id,
            identifier=str(username),
            reason="password_verified",
            authentication_method="password+mfa" if mfa_verified else "password",
        )
        principal = _build_local_jwt_user(user_record)
        return jsonify({
            "token": access_token,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "session_id": session_id,
            "user": {
                "id": principal.user_id,
                "username": principal.username,
                "tenant_id": principal.tenant_id,
                "roles": principal.roles,
                "permissions": principal.permissions,
                "email_verified": bool((user_record.attributes or {}).get("email_verified", False)),
                "onboarding_completed": bool((user_record.attributes or {}).get("onboarding_completed", False)),
            },
            "user_id": principal.user_id,
            "username": principal.username,
            "tenant_id": principal.tenant_id,
            "email_verified": bool((user_record.attributes or {}).get("email_verified", False)),
            "onboarding_completed": bool((user_record.attributes or {}).get("onboarding_completed", False)),
            "roles": principal.roles,
            "permissions": principal.permissions,
            "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
            "device_id": device_id,
            "risk": {
                "score": risk_result["risk_score"],
                "level": risk_result["risk_level"],
                "signals": risk_result["signals"],
            },
        }), 200

    user = _verify_credentials(username, password)
    if not user:
        if user_record is None:
            unknown_user = UserAccount(
                id="unknown-user",
                username=str(username),
                tenant_id=tenant_id,
                attributes={},
                roles=[],
                permissions=[],
                status="active",
                email="",
            )
            failure_state = _record_login_failure(
                unknown_user,
                tenant_id=tenant_id,
                ip_address=get_client_ip(request),
                device_id=device_throttle_id,
                identifier=str(username),
                persist_account=False,
            )
            if failure_state.get("limiter_unavailable"):
                _authentication_audit(tenant_id, "login.failed", "unavailable", identifier=str(username), reason="rate_limiter_unavailable")
                return jsonify({"error": "rate_limiter_unavailable", "message": "Authentication is temporarily unavailable.", "retry_after": failure_state.get("retry_after", 1)}), 503
            if failure_state.get("credential_stuffing_detected"):
                _authentication_audit(
                    tenant_id,
                    "login.credential_stuffing_detected",
                    "denied",
                    identifier=str(username),
                    reason="multiple_identifiers_from_shared_source",
                )
            if failure_state.get("brute_force_detected"):
                _authentication_audit(
                    tenant_id,
                    "login.brute_force_detected",
                    "denied",
                    identifier=str(username),
                    reason=failure_state.get("throttle_reason") or "account_rate_limit",
                )
        _authentication_audit(tenant_id, "login.failed", "failure", identifier=str(username), reason="invalid_credentials")
        return jsonify({"error": "invalid_credentials", "message": "Invalid email or password."}), 401

    user_id = f"user_{username}"
    roles = user.get("roles", ["auditor"])
    session_id = _new_session_id()
    organization_id = str(user.get("organization_id") or "").strip() or None
    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=username,
        tenant_id=user["tenant_id"],
        roles=roles,
        session_id=session_id,
        organization_id=organization_id,
    )
    refresh_token = AuthRBAC.generate_refresh_token(
        user_id=user_id,
        username=username,
        tenant_id=user["tenant_id"],
        roles=roles,
        session_id=session_id,
        organization_id=organization_id,
        device_id=device_id,
        user_agent=request.headers.get("User-Agent"),
        ip_address=get_client_ip(request),
    )

    legacy_email = user.get("email") or (username if "@" in str(username) else None)
    # Legacy credentials have no persisted device-risk evidence; suppress unverified new-device alerts.
    logger.info("Successful login for user_id=%s tenant_id=%s", user_id, user["tenant_id"])
    _authentication_audit(user["tenant_id"], "login.succeeded", "success", user_id=f"user_{username}", identifier=str(username), reason="password_verified")
    return jsonify({
        "token": token,
        "access_token": token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "session_id": session_id,
        "user_id": f"user_{username}",
        "username": username,
        "tenant_id": user["tenant_id"],
        "roles": user.get("roles", ["auditor"]),
        "permissions": AuthRBAC._get_permissions_for_roles(user.get("roles", ["auditor"])),
        "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
    }), 200


@_idempotent_route("/auth/login/email-otp/verify", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_login_email_otp_verify", fail_closed=True)
def verify_login_email_otp():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    challenge_id = str(payload.get("challenge_id") or "").strip()
    tenant_id = str(payload.get("tenant_id") or "").strip()
    code = str(payload.get("code") or "").strip()
    if not challenge_id or not tenant_id or not re.fullmatch(r"[0-9]{6}", code):
        return _api_error("invalid_login_challenge", "The verification code is invalid or has expired.", 400)

    session = SessionLocal()
    try:
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=challenge_id,
            tenant_id=tenant_id,
            purpose="login_mfa",
        ).first()
        if challenge is None or not verify_otp(session, challenge, code):
            session.commit()
            return _api_error("invalid_login_challenge", "The verification code is invalid or has expired.", 400)

        context = dict(challenge.context_json or {})
        account = session.query(UserAccount).filter_by(
            id=str(context.get("user_id") or ""),
            tenant_id=tenant_id,
        ).with_for_update().first()
        if account is None or account.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT:
            session.rollback()
            return _api_error("invalid_login_challenge", "The verification code is invalid or has expired.", 400)
        authentication_method = str(context.get("authentication_method") or "password+email_otp")
        if authentication_method not in {
            "password+email_otp",
            "google_oidc+email_otp",
            "oidc+email_otp",
        }:
            authentication_method = "password+email_otp"
        session.commit()

        if account.status != "active":
            return _login_account_status_failure(
                account,
                authentication_method=authentication_method,
            )
        if not bool((account.attributes or {}).get("email_verified", False)):
            _authentication_audit(
                tenant_id,
                "login.verification_required",
                "denied",
                user_id=account.id,
                identifier=account.email,
                reason="email_not_verified_at_mfa_completion",
                authentication_method=authentication_method,
            )
            return _api_error(
                "email_verification_required",
                "Verify your email before signing in.",
                403,
            )

        device_id = str(context.get("device_id") or uuid.uuid4().hex)
        risk_result = dict(context.get("risk") or {})
        risk_result.setdefault("risk_score", 0)
        risk_result.setdefault("risk_level", "low")
        risk_result.setdefault("signals", {})
        access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
            account,
            device_id=device_id,
            user_agent=request.headers.get("User-Agent"),
            ip_address=get_client_ip(request),
        )
        location_info = _trusted_location_from_request()
        _create_session_record(
            account,
            session_id,
            device_id,
            request.headers.get("User-Agent"),
            get_client_ip(request),
            authentication_method=authentication_method,
            mfa_verified=True,
            location_info=location_info,
            risk_result=risk_result,
        )
        _clear_login_failures(account)
        try:
            _send_login_detected_alert(account, session_id)
            if context.get("welcome_required"):
                _send_welcome_email_once(account)
        except (AuthenticationUnavailable, SQLAlchemyError, ValueError):
            logger.error("External identity MFA completion notifications could not be queued.")
        _authentication_audit(
            tenant_id,
            "login.succeeded",
            "success",
            user_id=account.id,
            identifier=account.email,
            reason="email_otp_verified",
            authentication_method=authentication_method,
        )
        principal = _build_local_jwt_user(account)
        onboarding_completed = bool((account.attributes or {}).get("onboarding_completed", False))
        requested_next = _validated_post_otp_path(context.get("next_path"))
        redirect_to = (requested_next if onboarding_completed else "/onboarding") or (
            "/dashboard" if onboarding_completed else "/onboarding"
        )
        return jsonify({
            "ok": True,
            "status": "VERIFIED",
            "redirectTo": redirect_to,
            "redirect_to": redirect_to,
            "token": access_token,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "session_id": session_id,
            "user_id": principal.user_id,
            "username": principal.username,
            "tenant_id": principal.tenant_id,
            "email_verified": bool((account.attributes or {}).get("email_verified", False)),
            "onboarding_completed": onboarding_completed,
            "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
            "device_id": device_id,
            "user": {
                "id": principal.user_id,
                "username": principal.username,
                "tenant_id": principal.tenant_id,
                "email_verified": bool((account.attributes or {}).get("email_verified", False)),
                "onboarding_completed": onboarding_completed,
            },
        }), 200
    finally:
        session.close()


@_idempotent_route("/auth/login/email-otp/resend", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_login_email_otp_resend", fail_closed=True)
def resend_login_email_otp():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    challenge_id = str(payload.get("challenge_id") or "").strip()
    tenant_id = str(payload.get("tenant_id") or "").strip()
    if not challenge_id or not tenant_id:
        return _api_error("invalid_login_challenge", "The verification request is invalid or has expired.", 400)

    session = SessionLocal()
    try:
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=challenge_id,
            tenant_id=tenant_id,
            purpose="login_mfa",
            consumed_at=None,
        ).first()
        if challenge is None:
            return _api_error("invalid_login_challenge", "The verification request is invalid or has expired.", 400)
        now = _now_utc()
        expires_at = challenge.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now:
            return _api_error("invalid_login_challenge", "The verification request is invalid or has expired.", 400)

        context = challenge.context_json if isinstance(challenge.context_json, dict) else {}
        account = session.query(UserAccount).filter_by(
            id=str(context.get("user_id") or ""),
            tenant_id=tenant_id,
            email=challenge.recipient,
        ).first()
        if account is None or account.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT:
            return _api_error("invalid_login_challenge", "The verification request is invalid or has expired.", 400)

        next_path = _validated_post_otp_path(context.get("next_path")) or "/dashboard"
        device_id = str(context.get("device_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", device_id):
            device_id = uuid.uuid4().hex
        risk_result = context.get("risk")
        if not isinstance(risk_result, dict):
            risk_result = {"risk_score": 0, "risk_level": "low", "signals": {}}
        authentication_method = context.get("authentication_method")
        if authentication_method not in {
            "password+email_otp",
            "google_oidc+email_otp",
            "oidc+email_otp",
        }:
            authentication_method = "password+email_otp"
    finally:
        session.close()

    return _start_login_email_mfa_challenge(
        account,
        next_path=next_path,
        device_id=device_id,
        risk_result=risk_result,
        authentication_method=authentication_method,
        welcome_required=bool(context.get("welcome_required")),
    )


@_idempotent_route("/auth/refresh", methods=["POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_refresh", fail_closed=True)
def refresh_auth_tokens():
    """Rotate a single-use refresh token using the HttpOnly refresh cookie."""
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    token = request.cookies.get(
        os.getenv("PESAGUARD_REFRESH_COOKIE_NAME", "pesaguard_refresh_token").strip()
        or "pesaguard_refresh_token"
    )
    if token and not trusted_cookie_auth_origin():
        return _api_error(
            "csrf_origin_denied",
            "This request could not be verified. Reload the page and try again.",
            403,
        )
    if not isinstance(token, str) or not token.strip():
        return _api_error("session_expired", "Your session expired. Verify your email to continue.", 401)

    try:
        rotated = AuthRBAC.rotate_refresh_token(
            token.strip(),
            device_id=payload.get("device_id"),
            user_agent=request.headers.get("User-Agent"),
            ip_address=get_client_ip(request),
        )
    except RefreshTokenRotationInProgress:
        response = jsonify({
            "error": "refresh_rotation_in_progress",
            "code": "refresh_rotation_in_progress",
            "message": "Your session is being refreshed in another tab. Retry with the updated session cookie.",
            "retryAfterSeconds": 1,
        })
        response.headers["Retry-After"] = "1"
        return response, 409
    if rotated is None:
        return _api_error("session_expired", "Your session expired. Verify your email to continue.", 401)

    user, replacement_refresh_token = rotated
    with SessionLocal() as lookup_session:
        account = lookup_session.query(UserAccount).filter_by(
            id=user.user_id,
            tenant_id=user.tenant_id,
        ).first()
    lifecycle = dict(account.attributes or {}) if account is not None else {}
    email_verified = bool(lifecycle.get("email_verified", False))
    onboarding_completed = bool(lifecycle.get("onboarding_completed", False))
    organization_id = str(lifecycle.get("organization_id") or user.organization_id or "").strip() or None
    if user.session_id:
        with SessionLocal() as bind_session:
            session_record = bind_session.query(UserSession).filter_by(
                id=user.session_id,
                user_id=user.user_id,
                tenant_id=user.tenant_id,
                active=True,
                state="ACTIVE",
            ).with_for_update().one_or_none()
            if session_record is None or (
                organization_id
                and session_record.organization_id is not None
                and session_record.organization_id != organization_id
            ):
                return _api_error("session_expired", "Your session expired. Verify your email to continue.", 401)
            if organization_id and session_record.organization_id is None:
                session_record.organization_id = organization_id
            # A page reload restores the user's active session. Treat the successful
            # refresh as activity and renew only the idle deadline; the absolute
            # lifetime remains fixed from the original authentication.
            now = _now_utc()
            metadata = dict(session_record.session_metadata or {})
            policy = metadata.get("session_policy")
            if not isinstance(policy, dict):
                policy = session_policy_for_roles(metadata.get("roles", []))
            absolute_expires_at = session_record.absolute_expires_at
            if absolute_expires_at is not None and absolute_expires_at.tzinfo is None:
                absolute_expires_at = absolute_expires_at.replace(tzinfo=timezone.utc)
            if absolute_expires_at is not None and absolute_expires_at <= now:
                session_record.active = False
                session_record.state = "EXPIRED"
                bind_session.commit()
                return _api_error("session_expired", "Your session expired. Verify your email to continue.", 401)
            session_record.last_activity_at = now
            session_record.expires_at = min(
                now + timedelta(seconds=policy["idle_timeout_seconds"]),
                absolute_expires_at or now + timedelta(seconds=policy["absolute_lifetime_seconds"]),
            )
            bind_session.commit()
    access_token = AuthRBAC.generate_token(
        user_id=user.user_id,
        username=user.username,
        tenant_id=user.tenant_id,
        roles=user.roles,
        session_id=user.session_id,
        organization_id=organization_id,
        email_verified=email_verified,
        onboarding_completed=onboarding_completed,
    )
    return jsonify({
        "access_token": access_token,
        "refresh_token": replacement_refresh_token,
        "token_type": "Bearer",
        "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
        "session_id": user.session_id,
        "user_id": user.user_id,
        "username": user.username,
        "tenant_id": user.tenant_id,
        "email_verified": email_verified,
        "onboarding_completed": onboarding_completed,
    }), 200


@_idempotent_route("/auth/check-email", methods=["POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_check_email")
def check_registered_email():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    email = _normalize_registration_email(data.get("email"))
    tenant_id = str(data.get("tenant_id") or "default").strip() or "default"
    if not email:
        return jsonify({"exists": False, "email_verified": False}), 200
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is None:
            return jsonify({"exists": False, "email_verified": False}), 200
        verified = bool((account.attributes or {}).get("email_verified", False))
        return jsonify({"exists": True, "email_verified": verified}), 200
    finally:
        session.close()


@_idempotent_route("/auth/sign-in/options", methods=["GET", "POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_sign_in_options")
def sign_in_options():
    return jsonify({
        "password_enabled": True,
        "password": True,
        "mfa": True,
        "passkey": False,
        "social": ["google"],
    }), 200


@_idempotent_route("/auth/passkey/login/options", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_passkey_login_options")
def passkey_login_options():
    return _api_error("passkey_not_enabled", "Passkey sign-in is not enabled for this account.", 404)


@_idempotent_route("/auth/passkey/login/verify", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_passkey_login_verify")
def passkey_login_verify():
    return _api_error("passkey_not_enabled", "Passkey sign-in is not enabled for this account.", 404)


@_idempotent_route("/auth/register", methods=["POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_register")
def register_user():
    """Create a new local user account with password and email verification rules."""
    data = request.json or {}
    result = _register_local_user(data)
    if result.get("status") == "accepted":
        return jsonify({"status": "accepted"}), 202
    email = _normalize_registration_email(data.get("email"))
    if result.get("status") == "unverified_account_resumed":
        return jsonify({
            "ok": True,
            "status": "UNVERIFIED_ACCOUNT_RESUMED",
            "maskedEmail": _mask_email(email) if email else None,
            "masked_email": _mask_email(email) if email else None,
            "deliveryStatus": result.get("delivery_status", "FAILED"),
            "delivery_status": result.get("delivery_status", "FAILED"),
            "cooldownSeconds": result.get("cooldown_seconds", 0),
            "cooldown_seconds": result.get("cooldown_seconds", 0),
            "redirectTo": "/verify-email",
            "verificationSessionId": result.get("verification_session_id"),
            "tenant_id": result.get("tenant_id", "default"),
            **(
                {"verification_token": result["verification_token"]}
                if _allow_test_verification_tokens() and result.get("verification_token")
                else {}
            ),
            **({"errorReason": result["error_reason"]} if result.get("error_reason") else {}),
        }), 200
    if "error" in result:
        status = 429 if result["error"] == "otp_rate_limited" else (
            403 if result["error"] == "invitation_required" else
            409 if result["error"] in {
                "EMAIL_ALREADY_VERIFIED",
                "account_unavailable",
                "account_ambiguous",
                "account_tenant_mismatch",
                "username_already_exists",
            } else 400
        )
        return jsonify(result), status
    return jsonify({
        "ok": True,
        **result,
        "status": "NEW_REGISTRATION",
        "redirectTo": "/verify-email",
        "masked_email": _mask_email(email) if email else None,
        "maskedEmail": _mask_email(email) if email else None,
        "verificationSessionId": result.get("verification_session_id"),
        "cooldown_seconds": result.get("cooldown_seconds", 60),
        "delivery_status": result.get("delivery_status", "SENT"),
        "deliveryStatus": result.get("delivery_status", "SENT"),
        "cooldownSeconds": result.get("cooldown_seconds", 60),
        "provider": result.get("provider", "none"),
        "fallbackUsed": result.get("fallback_used", False),
        **({"errorReason": result["error_reason"]} if result.get("error_reason") else {}),
        **({"failureReason": result["error_reason"]} if result.get("error_reason") else {}),
    }), 201


@_idempotent_route("/auth/verify-email", methods=["POST"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_verify_email")
def verify_email():
    """Verify a local-user email using the issued token."""
    data = request.json or {}
    email = _normalize_registration_email(data.get("email"))
    token = str(data.get("token") or "").strip()
    verification_session_id = str(
        data.get("verification_session_id") or data.get("verificationSessionId") or ""
    ).strip()

    if not email or not token:
        return jsonify({"error": "invalid_request", "message": "email and verification token are required."}), 400

    try:
        _ensure_revocation_store_ready()
    except AuthenticationUnavailable:
        logger.error("Email verification session state is unavailable.")
        return _api_error(
            "session_creation_failed",
            "The verified account session could not be completed.",
            500,
        )

    challenge = SessionLocal()
    user_record = None
    verification_user_id = None
    verified_account = None
    verified_full_name = None
    verification_state = "invalid"
    remaining_attempts = 0
    excess_attempt_challenge_id = None
    verified_session_tokens = None
    verification_context: Dict[str, Any] = {}
    try:
        challenge_query = challenge.query(CommunicationOtpChallenge).filter_by(
            recipient=email,
            purpose="email_verification",
        )
        if verification_session_id:
            challenge_query = challenge_query.filter_by(id=verification_session_id)
        stored_challenge = challenge_query.order_by(
            CommunicationOtpChallenge.created_at.desc()
        ).with_for_update().first()
        if stored_challenge is None:
            challenge.rollback()
            return jsonify({
                "error": "invalid_verification_token",
                "message": "The verification token is invalid or expired.",
            }), 400

        tenant_id = stored_challenge.tenant_id
        user_record = challenge.query(UserAccount).filter_by(
            email=email,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if user_record is None:
            challenge.rollback()
            return jsonify({
                "error": "invalid_verification_token",
                "message": "The verification token is invalid or expired.",
            }), 400
        verification_user_id = user_record.id
        if user_record.status not in {"pending_verification", "active"}:
            challenge.rollback()
            return _api_error(
                "account_unavailable",
                "This account cannot be verified. Contact support for assistance.",
                403,
            )

        if stored_challenge is not None:
            now = _now_utc()
            expires_at = stored_challenge.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                verification_state = "expired"
            elif stored_challenge.attempts >= stored_challenge.max_attempts:
                verification_state = "max_attempts"
            elif stored_challenge.consumed_at:
                verification_state = "invalid"
            elif (
                verification_session_id
                and not hmac.compare_digest(stored_challenge.id, verification_session_id)
            ):
                remaining_attempts = max(0, stored_challenge.max_attempts - stored_challenge.attempts)
                verification_state = "invalid"
            elif str((stored_challenge.context_json or {}).get("user_id") or user_record.id) != user_record.id:
                verification_state = "invalid"
            else:
                attempts_before_verification = stored_challenge.attempts
                if verify_otp(challenge, stored_challenge, token, now=now):
                    verification_state = "verified"
                    verification_context = dict(stored_challenge.context_json or {})
                    stored = challenge.query(UserAccount).filter_by(
                        id=user_record.id,
                        tenant_id=tenant_id,
                    ).with_for_update().first()
                    if stored is None:
                        challenge.rollback()
                        verification_state = "account_missing"
                    else:
                        pending_registration = verification_context.get("pending_registration")
                        try:
                            profile = _apply_pending_registration_update(
                                challenge,
                                stored,
                                pending_registration if isinstance(pending_registration, dict) else None,
                            )
                        except ValueError as exc:
                            challenge.rollback()
                            if str(exc) == "username_already_exists":
                                return _api_error("username_already_exists", "That username is already in use. Choose another username.", 409)
                            logger.error("Pending registration data could not be applied for user_id=%s", stored.id)
                            return _api_error(
                                "registration_update_invalid",
                                "The pending registration could not be applied. Please restart registration.",
                                409,
                            )

                        verified_attributes = dict(stored.attributes or {})
                        verified_attributes["email_verified"] = True
                        verified_attributes["email_verified_at"] = now.isoformat()
                        verified_attributes.setdefault("onboarding_completed", False)
                        verified_attributes.pop("email_verification", None)
                        verified_attributes.pop("email_verification_expires_at", None)
                        stored.attributes = verified_attributes
                        if stored.status == "pending_verification":
                            stored.status = "active"
                        identity = _upsert_user_identity(
                            challenge,
                            stored,
                            email_verified=True,
                            email_verified_at=now,
                            **profile,
                        )
                        for old_challenge in challenge.query(CommunicationOtpChallenge).filter_by(
                            tenant_id=tenant_id,
                            recipient=email,
                            purpose="email_verification",
                        ).all():
                            old_challenge.consumed_at = old_challenge.consumed_at or now
                            old_challenge.code_hash = ""
                            old_challenge.context_json = {
                                "user_id": stored.id,
                                "delivery_status": "CONSUMED",
                            }
                        try:
                            access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
                                stored,
                                device_id=data.get("device_id"),
                                user_agent=request.headers.get("User-Agent"),
                                ip_address=get_client_ip(request),
                                database_session=challenge,
                            )
                            _create_session_record(
                                stored,
                                session_id,
                                data.get("device_id"),
                                request.headers.get("User-Agent"),
                                get_client_ip(request),
                                authentication_method="email_verification",
                                database_session=challenge,
                            )
                            if not all((access_token, refresh_token, session_id, stored.id, stored.email)):
                                raise ValueError("verified account session is incomplete")
                            challenge.commit()
                            verified_session_tokens = (access_token, refresh_token, session_id)
                        except Exception:
                            challenge.rollback()
                            logger.error(
                                "Email verification and session transaction failed (user_id=%s).",
                                stored.id,
                            )
                            return _api_error(
                                "session_creation_failed",
                                "The verified account session could not be completed.",
                                500,
                            )
                        verified_account = stored
                        verified_full_name = (
                            identity.display_name
                            or " ".join(filter(None, (identity.first_name, identity.last_name)))
                            or None
                        )
                else:
                    remaining_attempts = max(
                        0,
                        stored_challenge.max_attempts - stored_challenge.attempts,
                    )
                    verification_state = "max_attempts" if remaining_attempts == 0 else "invalid"
                    if remaining_attempts == 0 and attempts_before_verification < stored_challenge.max_attempts:
                        excess_attempt_challenge_id = stored_challenge.id
        challenge.commit()
    finally:
        challenge.close()

    if excess_attempt_challenge_id:
        _send_excess_otp_attempt_alert(
            verification_user_id,
            email,
            excess_attempt_challenge_id,
            "email verification",
        )

    if verification_state == "expired":
        return jsonify({"error": "OTP_EXPIRED", "message": "This verification code has expired. Request a new code."}), 400
    if verification_state == "max_attempts":
        return jsonify({"error": "OTP_MAX_ATTEMPTS", "message": "Too many incorrect attempts. Request a new verification code."}), 423
    if verification_state == "account_missing":
        return _api_error("user_not_found", "User account could not be activated.", 404)
    if verification_state != "verified":
        return jsonify({
            "error": "OTP_INVALID",
            "remaining_attempts": remaining_attempts,
            "message": f"Incorrect verification code. Check the 6 digits and try again ({remaining_attempts} attempts left).",
        }), 400

    if verified_account is None:
        return _api_error("user_not_found", "User account could not be activated.", 404)
    if verified_session_tokens is None:
        return _api_error(
            "session_creation_failed",
            "The verified account session could not be completed.",
            500,
        )
    _send_welcome_email_once(verified_account)
    access_token, refresh_token, session_id = verified_session_tokens
    onboarding_completed = bool(
        (verified_account.attributes or {}).get("onboarding_completed", False)
    )
    requested_next = _validated_post_otp_path(verification_context.get("next_path"))
    redirect_to = (requested_next if onboarding_completed else "/onboarding") or (
        "/dashboard" if onboarding_completed else "/onboarding"
    )
    return jsonify({
        "ok": True,
        "status": "VERIFIED",
        "redirectTo": redirect_to,
        "redirect_to": redirect_to,
        "email_verified": True,
        "onboarding_completed": onboarding_completed,
        "user_id": verification_user_id,
        "email": email,
        "tenant_id": tenant_id,
        "username": verified_account.username,
        "user": {
            "id": verified_account.id,
            "email": verified_account.email,
            "username": verified_account.username,
            "fullName": verified_full_name,
            "emailVerified": True,
            "email_verified": True,
            "onboardingCompleted": onboarding_completed,
            "onboarding_completed": onboarding_completed,
        },
        "access_token": access_token,
        "refresh_token": refresh_token,
        "session_id": session_id,
        "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
    }), 200


_ONBOARDING_STEPS = {
    "organization", "verification", "sources", "team_access", "review",
}
_ONBOARDING_ORGANIZATION_FIELDS = {
    "organization_name", "organization_description", "legal_registered_name",
    "organization_type", "organization_type_other", "industry", "industry_other",
    "registration_status", "registration_number", "incorporation_date",
    "registration_country", "registration_authority", "tax_identifier",
    "employee_count", "branch_count", "business_size", "finance_user_count",
    "country", "region", "city", "physical_address", "postal_address",
    "postal_code", "business_email", "contact_phone", "business_website",
    "organization_logo", "primary_contact_name", "primary_contact_title",
    "primary_contact_email", "primary_contact_phone", "preferred_display_name",
    "workspace_name", "workspace_slug", "default_currency", "time_zone",
}
_ONBOARDING_STEP_FIELDS = {
    "organization": _ONBOARDING_ORGANIZATION_FIELDS | {"use_cases"},
    "verification": _ONBOARDING_ORGANIZATION_FIELDS | {
        "verification_people", "ownership_records", "authorized_representatives",
        "submitter_is_director", "license_sector",
    },
    "sources": {
        "payment_source", "record_source", "selected_source_ids",
        "selected_service_ids", "financial_source_configurations", "monthly_volume",
        "mpesa_configuration_draft", "use_cases",
    },
    "team_access": set(),
    "review": {"terms_accepted"},
}
_ONBOARDING_REPRESENTATIVE_STEP_FIELDS = {
    "organization": _ONBOARDING_ORGANIZATION_FIELDS | {"use_cases"},
    "verification": {
        "ownership_records", "authorized_representatives",
        "submitter_is_director", "license_sector",
    },
    "sources": {
        "payment_source", "record_source", "selected_source_ids",
        "use_cases", "monthly_volume",
    },
}
_ONBOARDING_DOCUMENT_TYPES = {
    "certificate_of_incorporation",
    "memorandum_articles",
    "beneficial_ownership_disclosure",
    "kra_pin_certificate",
    "authorized_signatory_id",
    "authorization_letter",
    "mpesa_account_proof",
    "bank_settlement_proof",
    "regulatory_license",
}
_MAX_ONBOARDING_EVIDENCE_BYTES = 10 * 1024 * 1024
_ONBOARDING_WIZARD_STEPS = (
    "welcome",
    "organization",
    "verification",
    "sources",
    "team_access",
    "review",
)


class _AssistedCaseEvidenceConflict(Exception):
    def __init__(self, code: str):
        self.code = code


class _OnboardingDocumentRequirementsConfigurationError(ValueError):
    pass


class _OnboardingEvidenceEmailQueueError(RuntimeError):
    pass


def _validated_onboarding_evidence_upload(upload):
    if upload is None:
        return None, ("missing_document", "Choose a file to upload.", 400)
    file_name = secure_filename(upload.filename or "")
    if not file_name or len(file_name) > 255:
        return None, ("invalid_document_name", "The file name is invalid.", 400)
    content = upload.stream.read(_MAX_ONBOARDING_EVIDENCE_BYTES + 1)
    if not content:
        return None, ("empty_document", "The selected file is empty.", 400)
    if len(content) > _MAX_ONBOARDING_EVIDENCE_BYTES:
        return None, ("document_too_large", "Choose a file no larger than 10 MB.", 413)

    content_type = (upload.mimetype or "").lower()
    extension = file_name.rsplit(".", 1)[-1].lower() if "." in file_name else ""
    content_matches = (
        (content_type == "application/pdf" and extension == "pdf"
         and content[:1024].find(b"%PDF-") >= 0 and b"%%EOF" in content[-1024:])
        or (content_type == "image/jpeg" and extension in {"jpg", "jpeg"}
            and content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"))
        or (content_type == "image/png" and extension == "png"
            and content.startswith(b"\x89PNG\r\n\x1a\n") and b"IEND" in content[-16:])
    )
    if not content_matches:
        return None, (
            "invalid_document_content",
            "The file extension, media type, or file signature is invalid. Upload a valid PDF, JPG, or PNG.",
            400,
        )
    return (file_name, content_type, content), None


def _assisted_case_can_collect_evidence(session, case: AssistedOnboardingCase) -> bool:
    if case.status in {
        "submitted", "under_review", "approved", "provisioning", "active",
        "rejected", "withdrawn", "closed", "cancelled",
    }:
        return False
    application_status = session.query(OnboardingSubmission.application_status).filter_by(
        tenant_id=case.tenant_id,
        organization_id=case.organization_id,
    ).scalar()
    return application_status is None or application_status == "ACTION_REQUIRED"


def _default_onboarding_data(account: UserAccount, display_name: str) -> Dict[str, Any]:
    return {
        "organization_name": "",
        "organization_description": "",
        "legal_registered_name": "",
        "organization_type": "",
        "organization_type_other": "",
        "industry": "",
        "industry_other": "",
        "registration_status": "In progress",
        "registration_number": "",
        "incorporation_date": "",
        "registration_country": "Kenya",
        "registration_authority": "",
        "tax_identifier": "",
        "verification_people": [],
        "ownership_records": [],
        "authorized_representatives": [],
        "submitter_is_director": True,
        "license_sector": "not_applicable",
        "employee_count": "",
        "branch_count": "",
        "business_size": "",
        "finance_user_count": "",
        "country": "Kenya",
        "region": "",
        "city": "",
        "physical_address": "",
        "postal_address": "",
        "postal_code": "",
        "business_email": account.email or "",
        "contact_phone": "",
        "business_website": "",
        "organization_logo": "",
        "primary_contact_name": display_name,
        "primary_contact_title": "",
        "primary_contact_email": account.email or "",
        "primary_contact_phone": "",
        "preferred_display_name": display_name,
        "workspace_name": "",
        "workspace_slug": "",
        "default_currency": "KES",
        "time_zone": "Africa/Nairobi",
        "use_cases": [],
        "monthly_volume": "",
        "reconciliation_method": "",
        "terms_accepted": False,
        "payment_source": "",
        "record_source": "",
        "selected_source_ids": [],
        "selected_service_ids": [],
        "financial_source_configurations": {},
        "mpesa_configuration_draft": {
            "shortcode": "",
            "shortcode_type": "",
            "business_identifier_name": "",
            "register_callbacks": False,
        },
        "reconciliation_draft": None,
    }


def _read_onboarding_draft(attributes: Dict[str, Any]) -> Dict[str, Any]:
    stored = attributes.get("onboarding_data", {})
    if isinstance(stored, str):
        stored = decrypt_value(stored)
    if not isinstance(stored, dict):
        raise ValueError("Stored onboarding data is not a valid object.")
    return stored


def _onboarding_step_statuses(
    data: Dict[str, Any],
    current_step: str,
    verification_status: str,
) -> Dict[str, str]:
    is_complete = {
        "welcome": current_step != "welcome",
        "organization": all(str(data.get(field) or "").strip() for field in (
            "organization_name", "organization_type", "registration_number",
            "tax_identifier", "contact_phone", "region", "city", "workspace_name",
            "workspace_slug",
        )),
        "verification": verification_status in {"review_required", "verified", "not_required"},
        "sources": bool(data.get("selected_source_ids")) or current_step in {"team_access", "review", "complete"},
        "team_access": current_step in {"review", "complete"},
        "review": bool(data.get("terms_accepted")) and verification_status in {"review_required", "verified"},
    }
    current_wizard_step = current_step if current_step in _ONBOARDING_WIZARD_STEPS else "organization"
    current_index = _ONBOARDING_WIZARD_STEPS.index(current_wizard_step)
    statuses: Dict[str, str] = {}
    for index, step in enumerate(_ONBOARDING_WIZARD_STEPS):
        if is_complete[step]:
            statuses[step] = "COMPLETED"
        elif index == current_index:
            statuses[step] = "IN_PROGRESS"
        elif index < current_index:
            statuses[step] = "NEEDS_ATTENTION"
        else:
            statuses[step] = "NOT_STARTED"
    return statuses


def _onboarding_state(
    data: Dict[str, Any],
    current_step: str,
    verification_status: str,
    *,
    last_saved_at: Optional[str] = None,
    activation_status: str = "DRAFT",
) -> Dict[str, Any]:
    statuses = _onboarding_step_statuses(data, current_step, verification_status)
    completed_count = sum(status == "COMPLETED" for status in statuses.values())
    completion_percentage = int(round((completed_count / len(_ONBOARDING_WIZARD_STEPS)) * 100))
    return {
        "current_step": current_step,
        "completed_steps": [
            step for step, status in statuses.items() if status == "COMPLETED"
        ],
        "step_statuses": statuses,
        "completion_percentage": completion_percentage,
        "last_saved_at": last_saved_at,
        "activation_status": activation_status,
    }


_CANONICAL_ONBOARDING_METHODS = {
    "SELF_SERVICE",
    "ASSISTED",
}


def _canonical_application_status(status: str) -> str:
    return {
        "queued": "SUBMITTED",
        "submitted": "SUBMITTED",
        "needs_information": "ACTION_REQUIRED",
        "approved": "APPROVED",
        "rejected": "REJECTED",
        "queue_failed": "PROVISIONING_FAILED",
    }.get(str(status or "").strip().lower(), "DRAFT")


def _onboarding_method_from_attributes(attributes: Dict[str, Any]) -> str:
    method = str(attributes.get("onboarding_method") or "").strip().upper()
    if method in _CANONICAL_ONBOARDING_METHODS:
        return method
    if method == "ADMIN_PROVISIONED":
        return "ASSISTED"
    return "SELF_SERVICE"


def _onboarding_application_version(
    organization_id: str,
    data: Dict[str, Any],
    agreements: Dict[str, str],
    documents: list[Dict[str, Any]],
    application_state: Dict[str, Any] | None = None,
) -> str:
    material = {
        "organization_id": organization_id,
        # This legacy progress checkbox is not the signed acceptance. The
        # required document versions are bound separately and checked on submit.
        "onboarding_data": {key: value for key, value in data.items() if key != "terms_accepted"},
        "agreements": agreements,
        "documents": documents,
        "application_state": application_state or {},
    }
    canonical = json.dumps(
        material,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _assigned_assisted_case_for_representative(
    session,
    *,
    tenant_id: str,
    user_id: str,
    case_id: str,
    lock: bool = False,
) -> tuple[UserAccount, AssistedOnboardingCase, Organization] | None:
    account_query = session.query(UserAccount).filter_by(
        id=user_id,
        tenant_id=tenant_id,
        status="active",
    )
    case_query = session.query(AssistedOnboardingCase).filter_by(
        id=case_id,
        tenant_id=tenant_id,
        assigned_to_user_id=user_id,
    )
    if lock:
        account_query = account_query.with_for_update()
        case_query = case_query.with_for_update()
    account = account_query.first()
    if account is None or not isinstance(account.roles, list):
        return None
    roles = AuthRBAC.normalize_roles(account.roles)
    if not roles.intersection({"super-admin"}):
        return None
    case = case_query.first()
    if case is None or not case.organization_id:
        return None
    organization_query = session.query(Organization).filter_by(
        id=case.organization_id,
        tenant_id=tenant_id,
    )
    if lock:
        organization_query = organization_query.with_for_update()
    organization = organization_query.first()
    if organization is None:
        return None
    return account, case, organization


def _assisted_case_document_access(
    session,
    principal,
    *,
    tenant_id: str,
    user_id: str,
    case_id: str,
    lock: bool = False,
):
    try:
        is_manager = AuthRBAC.check_permission(principal, "manage:all_tenants")
    except AuthenticationUnavailable:
        return None, _api_error(
            "authorization_unavailable",
            "Onboarding document access could not be verified. Try again.",
            503,
        )
    case_query = session.query(AssistedOnboardingCase).filter_by(
        id=case_id,
        tenant_id=tenant_id,
    )
    if lock:
        case_query = case_query.with_for_update()
    case = case_query.first()
    if case is None:
        return None, _api_error("assisted_case_not_found", "The assisted onboarding case could not be found.", 404)
    if is_manager:
        organization_query = session.query(Organization).filter_by(
            id=case.organization_id,
            tenant_id=tenant_id,
        )
        if lock:
            organization_query = organization_query.with_for_update()
        organization = organization_query.first()
    else:
        assigned = _assigned_assisted_case_for_representative(
            session,
            tenant_id=tenant_id,
            user_id=user_id,
            case_id=case_id,
            lock=lock,
        )
        if assigned is None:
            return None, _api_error("assisted_case_not_found", "The assisted onboarding case could not be found.", 404)
        _representative_account, case, organization = assigned
    if organization is None:
        return None, _api_error("assisted_case_not_found", "The assisted onboarding case could not be found.", 404)
    applicant_query = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=tenant_id,
        status="active",
    )
    if lock:
        applicant_query = applicant_query.with_for_update()
    applicant = applicant_query.first()
    applicant_attributes = dict(applicant.attributes or {}) if applicant is not None else {}
    assistance = applicant_attributes.get("assisted_document_assistance")
    if (
        not applicant_attributes.get("email_verified", False)
        or not isinstance(assistance, dict)
        or assistance.get("authorized") is not True
    ):
        return None, _api_error(
            "document_assistance_not_authorized",
            "The applicant must explicitly authorize representative document assistance first.",
            403,
        )
    return case, None


def _onboarding_mpesa_application_state(session, tenant_id: str, organization_id: str) -> list[dict[str, Any]]:
    integrations = session.query(MpesaIntegration).filter_by(
        tenant_id=tenant_id,
        organization_id=organization_id,
    ).order_by(MpesaIntegration.id.asc()).all()
    services = session.query(MpesaServiceConfiguration).filter_by(
        tenant_id=tenant_id,
        organization_id=organization_id,
    ).order_by(MpesaServiceConfiguration.id.asc()).all()
    services_by_integration: dict[str, list[dict[str, Any]]] = {}
    for service in services:
        services_by_integration.setdefault(service.integration_id, []).append({
            "service_code": service.service_code,
            "requirement_status": service.requirement_status,
            "configuration_status": service.configuration_status,
            "authorization_status": service.authorization_status,
            "verification_status": service.verification_status,
            "operational_status": service.operational_status,
            "enabled": bool(service.enabled),
            "callback_status": service.callback_status,
            "updated_at": service.updated_at.isoformat(),
        })

    state = [{
        "id": integration.id,
        "environment": integration.environment,
        "account_type": integration.account_type,
        "shortcode_masked": ("*" * max(0, len(str(integration.shortcode or "")) - 2))
        + str(integration.shortcode or "")[-2:],
        "status": integration.status,
        "credential_version": integration.credential_version,
        "updated_at": integration.updated_at.isoformat(),
        "services": services_by_integration.get(integration.id, []),
    } for integration in integrations]

    providers = session.query(PaymentProvider).filter_by(
        tenant_id=tenant_id,
        organization_id=organization_id,
        provider_type="mpesa",
    ).order_by(PaymentProvider.id.asc()).all()
    integration_provider_ids = {integration.provider_id for integration in integrations}
    for provider in providers:
        if provider.id in integration_provider_ids:
            continue
        account_configuration = provider.account_configuration or {}
        api_configuration = provider.api_configuration or {}
        credentials = provider.credentials or {}
        shortcode = str(account_configuration.get("shortcode") or "")
        state.append({
            "id": provider.id,
            "environment": str(api_configuration.get("environment") or "sandbox"),
            "account_type": str(account_configuration.get("account_type") or "PAYBILL"),
            "shortcode_masked": f"••••{shortcode[-2:]}" if shortcode else "",
            "status": provider.connection_status,
            "credentials_configured": all(
                isinstance(credentials.get(field), dict)
                for field in ("consumer_key", "consumer_secret")
            ),
            "callback_status": str((provider.health_details or {}).get("callback_status") or "not_registered"),
            "updated_at": provider.updated_at.isoformat(),
        })
    return state


def _queue_onboarding_application_admin_notification(
    session,
    *,
    submission_id: str,
    application_reference: str,
    revision_number: int,
    organization: Organization,
    organization_name: str,
    account: UserAccount,
    identity: UserIdentity | None,
    submitted_at: datetime,
    document_count: int,
) -> int:
    from communications.email_catalog import (
        catalog_admin_action_url,
        queue_catalog_email_for_platform_admins,
    )

    owner_name = (
        (identity.display_name if identity else None)
        or " ".join(
            filter(
                None,
                (
                    identity.first_name if identity else None,
                    identity.last_name if identity else None,
                ),
            ),
        )
        or account.username
    )
    owner_information = owner_name
    if account.email and account.email.strip():
        owner_information = f"{owner_information} ({account.email.strip().lower()})"
    queued = queue_catalog_email_for_platform_admins(
        session,
        key="organization_awaiting_approval",
        event_id=f"{application_reference}:R{revision_number}",
        action_url=catalog_admin_action_url(
            "organization_awaiting_approval",
            reference=application_reference,
        ),
        event_timestamp=submitted_at,
        idempotency_key_prefix=(
            f"email-catalog:onboarding-application-submitted-admin:"
            f"{submission_id}:{revision_number}"
        ),
        template_variables={"organization_name": organization_name},
        details={
            "organization_name": organization_name,
            "application_id": application_reference,
            "owner_information": owner_information,
            "verification_completion_status": (
                "Organization verification was submitted and is awaiting review."
            ),
            "document_review_summary": (
                f"{document_count} current document(s) were submitted for review."
            ),
            "outstanding_requirements": (
                "Review the organization profile and submitted evidence."
            ),
            "current_application_status": "SUBMITTED",
            "submission_timestamp": submitted_at,
            "approval_action_link": catalog_admin_action_url(
                "organization_awaiting_approval",
                reference=application_reference,
            ),
        },
    )
    return queued


def _required_onboarding_documents(data: Dict[str, Any]) -> set[str]:
    default_requirements = {
        "certificate_of_incorporation",
        "beneficial_ownership_disclosure",
        "kra_pin_certificate",
        "authorized_signatory_id",
    }
    configured_requirements = os.getenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", "").strip()
    if configured_requirements:
        try:
            parsed_requirements = json.loads(configured_requirements)
        except json.JSONDecodeError as exc:
            raise _OnboardingDocumentRequirementsConfigurationError(
                "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS must contain a JSON object.",
            ) from exc
        if not isinstance(parsed_requirements, dict) or len(parsed_requirements) > 32:
            raise _OnboardingDocumentRequirementsConfigurationError(
                "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS must map organization types to document lists.",
            )
        requirements_by_type: dict[str, set[str]] = {}
        for organization_type, document_types in parsed_requirements.items():
            normalized_type = str(organization_type or "").strip().upper()
            if (
                not re.fullmatch(r"[A-Z0-9 _-]{1,64}", normalized_type)
                or normalized_type in requirements_by_type
                or not isinstance(document_types, list)
                or len(document_types) > len(_ONBOARDING_DOCUMENT_TYPES)
            ):
                raise _OnboardingDocumentRequirementsConfigurationError(
                    "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS contains an invalid entry.",
                )
            normalized_documents = {
                str(document_type or "").strip().lower()
                for document_type in document_types
            }
            if (
                len(normalized_documents) != len(document_types)
                or not normalized_documents.issubset(_ONBOARDING_DOCUMENT_TYPES)
            ):
                raise _OnboardingDocumentRequirementsConfigurationError(
                    "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS contains an unsupported document type.",
                )
            requirements_by_type[normalized_type] = normalized_documents
        organization_type = str(data.get("organization_type") or "").strip().upper()
        required = requirements_by_type.get(
            organization_type,
            requirements_by_type.get("DEFAULT", default_requirements),
        ).copy()
    else:
        required = default_requirements
    if data.get("license_sector") != "not_applicable":
        required.add("regulatory_license")
    if data.get("submitter_is_director", True) is False:
        required.add("authorization_letter")
    return required


def _configured_onboarding_agreements() -> list[dict[str, Any]]:
    definitions = (
        ("terms_of_service", "Terms of Use", "PESAGUARD_ONBOARDING_TERMS"),
        ("privacy_policy", "Privacy Policy", "PESAGUARD_ONBOARDING_PRIVACY"),
        ("data_processing_agreement", "Data Processing Agreement", "PESAGUARD_ONBOARDING_DPA"),
    )
    site_origin = public_url("/").rstrip("/")
    published_documents = {
        "terms_of_service": ("2026-10-11", f"{site_origin}/terms"),
        "privacy_policy": ("2026-10-11", f"{site_origin}/privacy"),
    }
    agreements: list[dict[str, Any]] = []
    for agreement_id, title, prefix in definitions:
        default_version, default_url = published_documents.get(agreement_id, ("", ""))
        version = os.getenv(f"{prefix}_VERSION", "").strip() or default_version
        document_url = os.getenv(f"{prefix}_URL", "").strip() or default_url
        parsed_url = urlparse(document_url)
        valid_url = is_url_for("public", document_url) and (
            not parsed_url.username
            and not parsed_url.password
            and not parsed_url.fragment
            and len(document_url) <= 2048
        )
        available = bool(version and len(version) <= 80 and valid_url)
        required = agreement_id != "data_processing_agreement" or available
        agreements.append({
            "id": agreement_id,
            "title": title,
            "version": version if available else None,
            "url": document_url if available else None,
            "required": required,
            "available": available,
            **({
                "request_url": f"{site_origin}/contact/sales"
            } if agreement_id == "data_processing_agreement" and not available else {}),
        })
    return agreements


def _onboarding_platform_services(session) -> list[dict[str, Any]]:
    definitions = (
        ("transaction-processing", "Transaction Processing"),
        ("reconciliation", "Reconciliation Engine"),
        ("risk-fraud", "Fraud & Anomaly Detection"),
        ("reports-exports", "Reporting Suite"),
        ("notifications-email", "Notifications & Alerts"),
        ("authentication-access", "Audit & Access Control"),
    )
    snapshot = session.query(PublicStatusSnapshot).order_by(
        PublicStatusSnapshot.checked_at.desc(),
    ).first()
    service_statuses: dict[str, str] = {}
    checked_at = None
    snapshot_is_current = False
    if snapshot is not None:
        checked_at = snapshot.checked_at
        normalized_checked_at = (
            checked_at.replace(tzinfo=timezone.utc)
            if checked_at.tzinfo is None
            else checked_at.astimezone(timezone.utc)
        )
        snapshot_is_current = (_now_utc() - normalized_checked_at).total_seconds() <= 300
        raw_services = snapshot.services if isinstance(snapshot.services, list) else []
        for service in raw_services:
            if not isinstance(service, dict):
                continue
            service_id = service.get("id")
            service_status = service.get("status")
            if isinstance(service_id, str) and isinstance(service_status, str):
                service_statuses[service_id] = service_status.lower()
    safe_statuses = {"operational", "degraded", "outage"}
    return [{
        "id": service_id,
        "name": name,
        "status": (
            service_statuses[service_id]
            if snapshot_is_current and service_statuses.get(service_id) in safe_statuses
            else "unknown"
        ),
        "checked_at": (
            checked_at.astimezone(timezone.utc).isoformat()
            if checked_at is not None and checked_at.tzinfo is not None
            else checked_at.replace(tzinfo=timezone.utc).isoformat()
            if checked_at is not None
            else None
        ),
    } for service_id, name in definitions]


def _ensure_onboarding_organization(
    session,
    account: UserAccount,
    attributes: Dict[str, Any],
    data: Dict[str, Any],
) -> tuple[Optional[Organization], Optional[str]]:
    tenant_id = str(account.tenant_id or "default")
    user_id = str(account.id)
    onboarding_method = _onboarding_method_from_attributes(attributes)
    organization_id = str(attributes.get("organization_id") or "").strip()
    organization = None
    if organization_id:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).with_for_update().first()
        if organization is None:
            return None, "invalid"
    else:
        organization = session.query(Organization).filter_by(
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).with_for_update().first()

    workspace_name = str(data.get("workspace_name") or data.get("organization_name") or "").strip()
    if not workspace_name:
        workspace_name = organization.name if organization else "Workspace setup"
    requested_slug = str(data.get("workspace_slug") or "").strip().lower()
    if not requested_slug:
        requested_slug = re.sub(r"[^a-z0-9]+", "-", workspace_name.lower()).strip("-")
    if not requested_slug:
        requested_slug = f"setup-{hashlib.sha256(user_id.encode('utf-8')).hexdigest()[:12]}"
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", requested_slug):
        return None, "invalid_slug"
    duplicate = session.query(Organization).filter_by(
        tenant_id=tenant_id,
        slug=requested_slug,
    ).first()
    if duplicate is not None and (organization is None or duplicate.id != organization.id):
        return None, "slug_taken"

    registration_number = str(data.get("registration_number") or "").strip()
    registration_digest = None
    if registration_number:
        normalized_registration = re.sub(r"[^A-Za-z0-9]", "", registration_number).upper()
        registration_digest = hashlib.sha256(normalized_registration.encode("utf-8")).hexdigest()
        duplicate_registration = session.query(Organization).filter(
            Organization.tenant_id == tenant_id,
            Organization.registration_number_digest == registration_digest,
        ).first()
        if duplicate_registration is not None and (
            organization is None or duplicate_registration.id != organization.id
        ):
            return None, "duplicate_registration"

    if organization is None:
        organization = Organization(
            id=f"org_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name=workspace_name[:160],
            slug=requested_slug,
            owner_user_id=user_id,
            onboarding_method=onboarding_method,
            registration_number_digest=registration_digest,
            status="draft",
            settings={},
            created_at=_now_utc(),
            updated_at=_now_utc(),
        )
        session.add(organization)
        session.flush()
    else:
        organization.name = workspace_name[:160]
        organization.slug = requested_slug
        if organization.registration_number_digest is None:
            organization.registration_number_digest = registration_digest
        if organization.status != "active":
            organization.status = "draft"

    attributes["organization_id"] = organization.id
    attributes["onboarding_method"] = organization.onboarding_method
    if organization.owner_user_id == user_id:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
            user_id=user_id,
        ).with_for_update().first()
        if membership is None:
            session.add(OrganizationMembership(
                id=f"member_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization.id,
                role="owner",
                active=True,
                created_at=_now_utc(),
            ))
        elif not membership.active or membership.role != "owner":
            membership.active = True
            membership.role = "owner"
    return organization, None


def _validate_reconciliation_draft(value: Dict[str, Any]) -> bool:
    if not value:
        return True
    expected_fields = {
        "name", "method", "primary_source_id", "primary_source_role",
        "comparison_source_id", "comparison_source_role", "reference_field",
        "amount_tolerance", "time_window_minutes", "time_zone",
        "processing_mode", "exception_severity", "require_manual_review",
        "workflows", "source_streams", "matching_passes", "exception_routing",
        "fraud_guardrails",
    }
    if set(value) != expected_fields:
        return False
    amount_tolerance = value.get("amount_tolerance")
    time_window = value.get("time_window_minutes")
    if (
        not isinstance(value.get("name"), str)
        or not 1 <= len(value["name"].strip()) <= 100
        or value.get("method") != "payment_to_ledger"
        or value.get("primary_source_id") != "mpesa"
        or value.get("primary_source_role") != "payment_source"
        or value.get("comparison_source_id") != "csv"
        or value.get("comparison_source_role") != "ledger"
        or value.get("reference_field") != "provider_reference"
        or not isinstance(amount_tolerance, str)
        or not re.fullmatch(r"(?:0|[1-9]\d{0,15})(?:\.\d{1,4})?", amount_tolerance)
        or type(time_window) is not int
        or not 1 <= time_window <= 10080
        or not isinstance(value.get("time_zone"), str)
        or value["time_zone"] not in {"Africa/Nairobi", "UTC"}
        or value.get("processing_mode") != "manual"
        or value.get("exception_severity") != "medium"
        or value.get("require_manual_review") is not True
        or not isinstance(value.get("exception_routing"), str)
        or value["exception_routing"] not in {
            "manual_review", "suspense_ledger", "dead_letter_queue",
        }
    ):
        return False

    workflows = value.get("workflows")
    if workflows != [{
        "method": "payment_to_ledger",
        "primary_source_id": "mpesa",
        "comparison_source_id": "csv",
    }]:
        return False
    streams = value.get("source_streams")
    if (
        not isinstance(streams, dict)
        or set(streams) != {"mpesa", "csv"}
        or any(
            not isinstance(items, list)
            or not items
            or len(items) > 4
            or any(
                not isinstance(item, str)
                or item not in {"payments", "refunds", "settlements", "adjustments"}
                for item in items
            )
            or len(set(items)) != len(items)
            for items in streams.values()
        )
    ):
        return False

    matching_passes = value.get("matching_passes")
    if not isinstance(matching_passes, list) or len(matching_passes) != 3:
        return False
    expected_passes = {
        "exact": {
            "id", "enabled", "order", "primary_field", "comparison_field",
        },
        "composite": {
            "id", "enabled", "order", "signals", "time_window_minutes",
        },
        "fuzzy": {
            "id", "enabled", "order", "primary_field", "comparison_field", "threshold",
        },
    }
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in matching_passes):
        return False
    by_id = {item["id"]: item for item in matching_passes}
    if set(by_id) != set(expected_passes):
        return False
    exact = by_id["exact"]
    composite = by_id["composite"]
    fuzzy = by_id["fuzzy"]
    if (
        any(set(by_id[key]) != fields for key, fields in expected_passes.items())
        or any(type(item.get("enabled")) is not bool for item in by_id.values())
        or type(exact.get("order")) is not int
        or exact.get("order") != 1
        or not isinstance(exact.get("primary_field"), str)
        or exact.get("primary_field") not in {"provider_reference", "transaction_id", "invoice_id"}
        or not isinstance(exact.get("comparison_field"), str)
        or exact.get("comparison_field") not in {"reference", "internal_ref", "invoice_id"}
        or type(composite.get("order")) is not int
        or composite.get("order") != 2
        or not isinstance(composite.get("signals"), list)
        or not 1 <= len(composite["signals"]) <= 2
        or any(
            not isinstance(signal, str) or signal not in {"amount", "phone"}
            for signal in composite["signals"]
        )
        or len(set(composite["signals"])) != len(composite["signals"])
        or type(composite.get("time_window_minutes")) is not int
        or composite.get("time_window_minutes") != time_window
        or type(fuzzy.get("order")) is not int
        or fuzzy.get("order") != 3
        or not isinstance(fuzzy.get("primary_field"), str)
        or fuzzy.get("primary_field") != "customer_name"
        or not isinstance(fuzzy.get("comparison_field"), str)
        or fuzzy["comparison_field"] not in {"debtor_name", "customer_name", "name"}
        or type(fuzzy.get("threshold")) not in {int, float}
        or not 0.7 <= fuzzy["threshold"] <= 1
    ):
        return False

    guardrails = value.get("fraud_guardrails")
    return (
        isinstance(guardrails, dict)
        and set(guardrails) == {
            "anomaly_detection_enabled", "velocity_enabled",
            "velocity_limit_per_minute", "isolation_forest_enabled",
        }
        and type(guardrails.get("anomaly_detection_enabled")) is bool
        and type(guardrails.get("velocity_enabled")) is bool
        and type(guardrails.get("velocity_limit_per_minute")) is int
        and 1 <= guardrails["velocity_limit_per_minute"] <= 1000
        and type(guardrails.get("isolation_forest_enabled")) is bool
    )


def _validate_onboarding_data(data: Any) -> Optional[Dict[str, str]]:
    if not isinstance(data, dict):
        return {"field": "onboarding", "message": "Onboarding data must be an object."}
    try:
        if len(json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")) > 512 * 1024:
            return {"field": "onboarding", "message": "Onboarding data exceeds the allowed size."}
    except (TypeError, ValueError):
        return {"field": "onboarding", "message": "Onboarding data contains unsupported values."}

    string_limits = {
        "organization_name": 160, "organization_description": 500,
        "legal_registered_name": 160, "organization_type": 80,
        "organization_type_other": 100, "industry": 100, "industry_other": 100,
        "registration_status": 64, "registration_number": 80,
        "incorporation_date": 10, "registration_country": 80,
        "registration_authority": 160, "tax_identifier": 32,
        "license_sector": 32, "employee_count": 32, "branch_count": 32,
        "business_size": 32, "finance_user_count": 32, "country": 80,
        "region": 80, "city": 120, "physical_address": 500,
        "postal_address": 500, "postal_code": 32, "business_email": 254,
        "contact_phone": 32, "business_website": 2048,
        "organization_logo": 512 * 1024, "primary_contact_name": 160,
        "primary_contact_title": 100, "primary_contact_email": 254,
        "primary_contact_phone": 32, "preferred_display_name": 160,
        "workspace_name": 160, "workspace_slug": 63, "default_currency": 3,
        "time_zone": 80, "monthly_volume": 32, "reconciliation_method": 80,
        "payment_source": 80, "record_source": 80,
    }
    allowed_fields = set(string_limits) | {
        "verification_people", "ownership_records", "authorized_representatives",
        "submitter_is_director",
        "use_cases", "terms_accepted", "selected_source_ids", "selected_service_ids",
        "financial_source_configurations", "mpesa_configuration_draft",
        "reconciliation_draft",
    }
    unknown_fields = sorted(set(data) - allowed_fields)
    if unknown_fields:
        return {"field": "onboarding", "message": "Onboarding data contains unsupported fields."}
    for key, value in data.items():
        if key in string_limits and (
            not isinstance(value, str) or len(value) > string_limits[key]
        ):
            return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} is invalid or too long."}
    for key in ("terms_accepted", "submitter_is_director"):
        if key in data and not isinstance(data[key], bool):
            return {"field": key, "message": "This field must be true or false."}
    for key in ("selected_source_ids", "selected_service_ids", "use_cases",
                "verification_people", "ownership_records", "authorized_representatives"):
        if key in data and (
            not isinstance(data[key], list) or len(data[key]) > 20
            or any(not isinstance(item, (str, dict)) for item in data[key])
        ):
            return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} contains invalid entries."}
    for key in ("selected_source_ids", "selected_service_ids"):
        if key in data and any(
            not isinstance(item, str) or not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", item)
            for item in data[key]
        ):
            return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} contains an invalid identifier."}
    if "selected_source_ids" in data and any(
        source_id != "mpesa" for source_id in data["selected_source_ids"]
    ):
        return {"field": "selected_source_ids", "message": "Choose a financial source supported by PesaGuard."}
    if "use_cases" in data and any(not isinstance(item, str) or len(item) > 80 for item in data["use_cases"]):
        return {"field": "use_cases", "message": "Use cases contain an invalid entry."}
    nested_fields = {
        "verification_people": {
            "name": str, "role": str, "id_type": str, "id_number": str, "email": str, "phone": str,
        },
        "ownership_records": {
            "id": str, "owner_type": str, "name": str, "relationship": str, "percentage": str,
            "voting_rights": str, "control_basis": str, "directness": str, "parent_entity": str,
            "country": str, "evidence": str,
        },
        "authorized_representatives": {
            "id": str, "name": str, "role": str, "email": str, "phone": str,
            "permissions": list, "authority_basis": str,
        },
    }
    for key, fields in nested_fields.items():
        if key not in data:
            continue
        for item in data[key]:
            if not isinstance(item, dict) or any(
                not isinstance(item.get(field), expected_type)
                for field, expected_type in fields.items()
            ):
                return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} contains an invalid record."}
            if any(len(value) > 500 for field, value in item.items() if isinstance(value, str)):
                return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} contains a value that is too long."}
        if key == "verification_people" and any(
            item["role"] not in {"director", "ubo", "director_ubo"}
            or item["id_type"] not in {"national_id", "passport"}
            for item in data[key]
        ):
            return {"field": key, "message": "Verification people contain an invalid role or identifier type."}
        if key == "ownership_records" and any(
            item["owner_type"] not in {"individual", "legal-entity"}
            or item["directness"] not in {"direct", "indirect"}
            for item in data[key]
        ):
            return {"field": key, "message": "Ownership records contain an invalid owner type or relationship."}
        if key == "authorized_representatives" and any(
            not isinstance(item["permissions"], list)
            or len(item["permissions"]) > 20
            or any(not isinstance(permission, str) or len(permission) > 80 for permission in item["permissions"])
            for item in data[key]
        ):
            return {"field": key, "message": "Authorized representative permissions are invalid."}
    for key in ("verification_people", "authorized_representatives"):
        if key in data:
            for item in data[key]:
                if item.get("email") and not _normalize_registration_email(item["email"]):
                    return {"field": key, "message": "Enter a valid email address for each contact."}
                if item.get("phone") and not re.fullmatch(r"\+?[0-9 ()-]{7,24}", item["phone"]):
                    return {"field": key, "message": "Enter a valid phone number for each contact."}
    if "ownership_records" in data and any(
        item["percentage"] and (
            not re.fullmatch(r"\d{1,3}(?:\.\d{1,2})?", item["percentage"])
            or float(item["percentage"]) > 100
        )
        for item in data["ownership_records"]
    ):
        return {"field": "ownership_records", "message": "Ownership percentages must be between 0 and 100."}
    for key in ("financial_source_configurations", "mpesa_configuration_draft"):
        if key in data and not isinstance(data[key], dict):
            return {"field": key, "message": f"{key.replace('_', ' ').capitalize()} must be an object."}
    if "reconciliation_draft" in data and data["reconciliation_draft"] is not None and not isinstance(data["reconciliation_draft"], dict):
        return {"field": "reconciliation_draft", "message": "Reconciliation settings must be an object."}
    if isinstance(data.get("reconciliation_draft"), dict) and not _validate_reconciliation_draft(data["reconciliation_draft"]):
        return {"field": "reconciliation_draft", "message": "Review the reconciliation rules and choose supported settings."}

    for key in ("business_email", "primary_contact_email"):
        value = data.get(key)
        if value and not _normalize_registration_email(value):
            return {"field": key, "message": "Enter a valid email address."}
    for key in ("contact_phone", "primary_contact_phone"):
        value = data.get(key)
        if value and not re.fullmatch(r"\+?[0-9 ()-]{7,24}", value):
            return {"field": key, "message": "Enter a valid contact phone number."}
    website = data.get("business_website")
    if website:
        parsed_website = urlparse(website)
        if parsed_website.scheme not in {"http", "https"} or not parsed_website.hostname or parsed_website.username or parsed_website.password:
            return {"field": "business_website", "message": "Enter a valid HTTP or HTTPS website URL."}
    registration_number = data.get("registration_number")
    if registration_number and not re.fullmatch(r"[A-Za-z0-9./ -]{2,80}", registration_number):
        return {"field": "registration_number", "message": "Enter a valid business registration number."}
    incorporation_date = data.get("incorporation_date")
    if incorporation_date:
        try:
            if datetime.strptime(incorporation_date, "%Y-%m-%d").date().isoformat() != incorporation_date:
                raise ValueError
        except ValueError:
            return {"field": "incorporation_date", "message": "Enter a valid registration date."}
    currency = data.get("default_currency")
    if currency and not re.fullmatch(r"[A-Z]{3}", currency):
        return {"field": "default_currency", "message": "Choose a valid three-letter currency code."}
    return None


@_idempotent_route("/auth/onboarding", methods=["GET"])
@require_auth()
def get_onboarding_status():
    """Return the authenticated user's persisted onboarding draft and step."""
    from pesaguard.modules.onboarding.formal_review import (
        applicant_delivery_explanation,
        applicant_status_during_delivery,
        pending_applicant_submission_delivery,
    )

    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    if not user_id:
        return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is None:
            return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
        identity = session.get(UserIdentity, account.id)
        attributes = dict(account.attributes or {})
        onboarding_completed = bool(attributes.get("onboarding_completed", False))
        document_assistance = attributes.get("assisted_document_assistance")
        document_assistance_authorized = (
            isinstance(document_assistance, dict)
            and document_assistance.get("authorized") is True
        )
        document_assistance_updated_at = (
            document_assistance.get("updated_at")
            if isinstance(document_assistance, dict)
            and isinstance(document_assistance.get("updated_at"), str)
            else None
        )
        display_name = (
            (identity.display_name if identity else None)
            or " ".join(filter(None, (identity.first_name, identity.last_name))) if identity else None
        ) or account.username
        try:
            onboarding_data = _default_onboarding_data(account, display_name)
            onboarding_data.update(_read_onboarding_draft(attributes))
        except (ValueError, TypeError):
            logger.exception("Persisted onboarding draft is unreadable (user_id=%s).", user_id)
            return _api_error("onboarding_draft_unavailable", "Saved onboarding data could not be loaded. Contact support.", 500)
        organization_id = _onboarding_organization_id(session, user_id, tenant_id) or ""
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).first() if organization_id else None
        organization_settings = dict(organization.settings or {}) if organization else {}
        saved_state = organization_settings.get("onboarding_state", {})
        if not isinstance(saved_state, dict):
            saved_state = {}
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
        ).order_by(OnboardingSubmission.created_at.desc()).first() if organization else None
        delivery = pending_applicant_submission_delivery(session, submission)
        application_status = applicant_status_during_delivery(
            submission, delivery, previously_completed=onboarding_completed,
        ) or (submission.application_status if submission else None)
        if application_status in {"DRAFT", "INVITED", "IN_PROGRESS"}:
            onboarding_completed = False
        activation_workflow = session.query(OrganizationApproval).filter_by(
            id=submission.activation_workflow_id,
            tenant_id=tenant_id,
            organization_id=organization.id,
        ).first() if submission and organization else None
        decision = session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission.id,
        ).order_by(OnboardingApplicationDecision.decided_at.desc()).first() if submission else None
        verification = attributes.get("organization_verification", {})
        verification_status = (
            str(verification.get("status", "not_started"))
            if isinstance(verification, dict) else "not_started"
        )
        current_step = saved_state.get(
            "current_step",
            attributes.get("onboarding_current_step", "welcome"),
        )
        if onboarding_completed:
            current_step = "complete"
        elif delivery is not None:
            current_step = "review"
        elif current_step == "reconciliation":
            current_step = "review" if onboarding_data.get("selected_source_ids") else "sources"
        elif current_step == "security":
            current_step = "review"
        elif current_step not in _ONBOARDING_STEPS and current_step != "welcome":
            current_step = "organization"
        workspace_is_active = (
            organization is not None
            and str(organization.status or "").strip().lower() == "active"
            and verification_status in {"verified", "not_required"}
        )
        if delivery is not None and application_status == "DRAFT":
            activation_status = "DRAFT"
        elif submission is not None:
            activation_status = (
                "ACTIVE"
                if workspace_is_active
                and getattr(submission, "application_status", None) == "ACTIVE"
                and getattr(submission, "provisioning_status", None) == "ACTIVE"
                else "PENDING_VERIFICATION"
            )
        else:
            activation_status = (
                "ACTIVE" if onboarding_completed and workspace_is_active
                else "PENDING_VERIFICATION" if onboarding_completed
                else str(saved_state.get("activation_status") or "DRAFT")
            )
        state = _onboarding_state(
            onboarding_data,
            str(current_step),
            verification_status,
            last_saved_at=saved_state.get("last_saved_at"),
            activation_status=activation_status,
        )
        return jsonify({
            "onboarding_required": not onboarding_completed,
            "current_step": current_step,
            "data": onboarding_data,
            "supported_currencies": ["KES"],
            "supported_time_zones": ["Africa/Nairobi", "UTC"],
            "organization_id": organization_id or None,
            "organization_status": organization.status if organization is not None else None,
            "completed_steps": state["completed_steps"],
            "step_statuses": state["step_statuses"],
            "completion_percentage": state["completion_percentage"],
            "last_saved_at": state["last_saved_at"],
            "activation_status": state["activation_status"],
            "onboarding_method": _onboarding_method_from_attributes(attributes),
            "assisted_document_assistance_authorized": document_assistance_authorized,
            "assisted_document_assistance_updated_at": document_assistance_updated_at,
            **({
                "application": {
                    "reference": submission.application_reference,
                    "status": application_status or _canonical_application_status(submission.status),
                    "legacy_status": submission.status,
                    "submission_delivery": delivery,
                    "onboarding_method": getattr(submission, "onboarding_method", None) or "SELF_SERVICE",
                    "current_step": getattr(submission, "current_step", None) or "review",
                    "organization_verification_status": getattr(submission, "organization_verification_status", None) or "NOT_STARTED",
                    "provisioning_status": getattr(submission, "provisioning_status", None) or "NOT_STARTED",
                    "integration_status": getattr(submission, "integration_status", None) or "NOT_CONFIGURED",
                    "customer_status_explanation": applicant_delivery_explanation(delivery) or submission.customer_status_explanation,
                    "customer_reason": decision.customer_reason if decision else None,
                    "reapplication_allowed": bool(decision and decision.reapplication_allowed),
                    "appeal_allowed": bool(decision and decision.appeal_allowed),
                    "appeal_deadline": decision.appeal_deadline.isoformat() if decision and decision.appeal_deadline else None,
                    "workflow_status": activation_workflow.status if activation_workflow else "unavailable",
                    "submitted_at": submission.submitted_at.isoformat() if not delivery and submission.submitted_at else None,
                    "updated_at": submission.updated_at.isoformat() if submission.updated_at else None,
                    "decision_at": decision.decided_at.isoformat() if decision and decision.decided_at else None,
                    "review_message": (
                        str(activation_workflow.reason or "")[:2000]
                        if submission.status == "needs_information" and activation_workflow else None
                    ),
                }
            } if submission else {}),
            "user": {
                "display_name": display_name,
                "email": account.email,
                "email_verified": bool(attributes.get("email_verified", False)),
                "registered_at": account.created_at.isoformat() if account.created_at else None,
            },
        }), 200


@_idempotent_route("/auth/onboarding/representative-document-assistance", methods=["POST"])
@require_auth()
def update_assisted_document_assistance_authorization():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"authorized"} or not isinstance(payload["authorized"], bool):
        return _api_error(
            "invalid_document_assistance_consent",
            "Choose whether to authorize or revoke representative document assistance.",
            400,
            {"field": "authorized"},
        )
    authorized = payload["authorized"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
            status="active",
        ).first()
        if account is None:
            return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
        if account.status != "active":
            return _api_error(
                "account_unavailable",
                "This account cannot accept a workspace invitation right now.",
                403,
            )
        attributes = dict(account.attributes or {})
        if (
            not attributes.get("email_verified", False)
            or str(attributes.get("onboarding_method") or "").upper() != "ASSISTED"
        ):
            return _api_error(
                "assisted_applicant_required",
                "Only a verified assisted-onboarding applicant can manage this authorization.",
                403,
            )
        case_id = str(attributes.get("assisted_case_id") or "").strip()
        organization_id = str(attributes.get("organization_id") or "").strip()
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).with_for_update().first() if organization_id and case_id else None
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
            owner_user_id=user_id,
            onboarding_method="ASSISTED",
        ).with_for_update().first() if organization_id else None
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
            status="active",
        ).with_for_update().first()
        attributes = dict(account.attributes or {}) if account is not None else {}
        if (
            account is None
            or not attributes.get("email_verified", False)
            or str(attributes.get("onboarding_method") or "").upper() != "ASSISTED"
            or str(attributes.get("organization_id") or "").strip() != organization_id
            or str(attributes.get("assisted_case_id") or "").strip() != case_id
        ):
            return _api_error(
                "assisted_applicant_required",
                "Only a verified assisted-onboarding applicant can manage this authorization.",
                403,
            )
        if organization is None or case is None:
            return _api_error(
                "assisted_case_not_found",
                "The associated assisted onboarding case could not be found.",
                404,
            )
        previous = attributes.get("assisted_document_assistance")
        previous_authorized = (
            isinstance(previous, dict) and previous.get("authorized") is True
        )
        if previous_authorized == authorized:
            return jsonify({
                "authorized": authorized,
                "updated_at": (
                    previous.get("updated_at")
                    if isinstance(previous, dict) else None
                ),
            }), 200
        updated_at = _now_utc()
        attributes["assisted_document_assistance"] = {
            "authorized": authorized,
            "authorized_by_user_id": user_id,
            "consent_version": "assisted-document-upload-v1",
            "updated_at": updated_at.isoformat(),
        }
        account.attributes = attributes
        case.updated_at = updated_at
        _onboarding_event(
            session,
            tenant_id=tenant_id,
            organization_id=organization.id,
            submission_id=None,
            event_type=(
                "assisted_document_assistance_authorized"
                if authorized else "assisted_document_assistance_revoked"
            ),
            idempotency_key=(
                f"assisted-document-assistance:{case.id}:"
                f"{int(authorized)}:{updated_at.isoformat()}"
            ),
            actor_user_id=user_id,
            visibility="customer",
            details={
                "authorized": authorized,
                "consent_version": "assisted-document-upload-v1",
            },
        )
        if case.assigned_to_user_id:
            _onboarding_notify(
                session,
                tenant_id=tenant_id,
                user_id=case.assigned_to_user_id,
                organization_id=organization.id,
                notification_type=(
                    "assisted_document_assistance_authorized"
                    if authorized else "assisted_document_assistance_revoked"
                ),
                title=(
                    "Document assistance authorized"
                    if authorized else "Document assistance authorization revoked"
                ),
                message=(
                    "The applicant authorized you to upload onboarding documents."
                    if authorized else "The applicant revoked representative document upload authorization."
                ),
                href="/settings/representative-assisted",
                idempotency_key=(
                    f"assisted-document-assistance-notification:{case.id}:"
                    f"{int(authorized)}:{updated_at.isoformat()}"
                ),
            )
        session.commit()
        return jsonify({"authorized": authorized, "updated_at": updated_at.isoformat()}), 200


def _onboarding_organization_id(session, user_id: str, tenant_id: str) -> Optional[str]:
    account = session.query(UserAccount).filter_by(
        id=user_id,
        tenant_id=tenant_id,
    ).first()
    if account is None:
        return None
    organization_id = str((account.attributes or {}).get("organization_id") or "").strip()
    if not organization_id:
        return None
    organization = session.query(Organization.id).filter_by(
        id=organization_id,
        tenant_id=tenant_id,
    ).first()
    if organization is None:
        return None
    if session.query(Organization.id).filter_by(
        id=organization_id,
        tenant_id=tenant_id,
        owner_user_id=user_id,
    ).first() is not None:
        return organization_id
    membership = session.query(OrganizationMembership.id).filter(
        OrganizationMembership.tenant_id == tenant_id,
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user_id,
        OrganizationMembership.active.is_(True),
        OrganizationMembership.role == "owner",
    ).first()
    return organization_id if membership is not None else None


def _serialize_onboarding_evidence(document: OnboardingEvidenceDocument) -> Dict[str, Any]:
    return {
        "id": document.id,
        "document_type": document.document_type,
        "version": document.version,
        "is_current": document.is_current,
        "verification_status": document.verification_status,
        "rejection_reason": document.rejection_reason,
        "expires_at": document.expires_at.isoformat() if document.expires_at else None,
        "file_name": document.file_name,
        "content_type": document.content_type,
        "size_bytes": document.size_bytes,
        "content_sha256": document.content_sha256,
        "uploaded_at": document.uploaded_at.isoformat(),
        "storage_status": document.storage_status,
        "organization_id": document.organization_id,
        "assisted_case_id": document.assisted_case_id,
        "uploaded_by_user_id": document.user_id,
        "download_url": f"/auth/onboarding/verification-documents/{document.id}/download",
    }


def _queue_onboarding_document_uploaded_email(session, document, organization):
    owner = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=document.tenant_id,
        status="active",
    ).one_or_none() if organization.owner_user_id else None
    attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
    if (
        owner is None
        or attributes.get("email_verified") is not True
        or not str(owner.email or "").strip()
    ):
        return None

    submission = session.query(OnboardingSubmission).filter_by(
        tenant_id=document.tenant_id,
        organization_id=organization.id,
    ).order_by(OnboardingSubmission.created_at.desc()).first()
    application_reference = submission.application_reference if submission else organization.id

    from communications.email_catalog import queue_catalog_email_for_account

    try:
        notification = queue_catalog_email_for_account(
            session,
            key="document_uploaded_confirmation",
            tenant_id=document.tenant_id,
            account=owner,
            event_id=document.id,
            event_timestamp=document.uploaded_at,
            template_variables={"organization_name": organization.name},
            details={
                "organization_name": organization.name,
                "application_reference": application_reference,
                "document_category": document.document_type.replace("_", " ").title(),
                "document_display_name": document.file_name,
                "upload_timestamp": document.uploaded_at,
            },
        )
    except ValueError as exc:
        raise _OnboardingEvidenceEmailQueueError(
            "The document upload email could not be queued."
        ) from exc
    except SQLAlchemyError as exc:
        raise _OnboardingEvidenceEmailQueueError(
            "The document upload email could not be queued."
        ) from exc
    if notification is None:
        raise _OnboardingEvidenceEmailQueueError("The document upload email could not be queued.")
    return notification


@_idempotent_route("/auth/onboarding/admin/document-reviews", methods=["GET"])
@require_auth("manage:all_tenants")
def list_onboarding_evidence_reviews():
    from pesaguard.modules.onboarding.formal_review import organization_has_current_formal_application

    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return _api_error("invalid_pagination", "Use a valid review queue limit and offset.", 400)
    review_statuses = {"UPLOADED", "UNDER_REVIEW", "REUPLOAD_REQUIRED", "REJECTED"}
    with SessionLocal() as session:
        query = session.query(OnboardingEvidenceDocument, Organization).join(
            Organization,
            (Organization.id == OnboardingEvidenceDocument.organization_id)
            & (Organization.tenant_id == OnboardingEvidenceDocument.tenant_id),
        ).filter(
            OnboardingEvidenceDocument.is_current.is_(True),
            OnboardingEvidenceDocument.storage_status == "stored",
            OnboardingEvidenceDocument.verification_status.in_(review_statuses),
            organization_has_current_formal_application(
                OnboardingEvidenceDocument.tenant_id,
                OnboardingEvidenceDocument.organization_id,
            ),
        )
        total = query.count()
        rows = query.order_by(
            OnboardingEvidenceDocument.uploaded_at.asc(),
        ).offset(offset).limit(limit).all()
        return jsonify({
            "items": [{
                "id": document.id,
                "tenant_id": document.tenant_id,
                "organization_id": organization.id,
                "assisted_case_id": document.assisted_case_id,
                "organization_name": organization.name,
                "uploaded_by_user_id": document.user_id,
                "document_type": document.document_type,
                "version": document.version,
                "file_name": document.file_name,
                "content_type": document.content_type,
                "size_bytes": document.size_bytes,
                "content_sha256": document.content_sha256,
                "verification_status": document.verification_status,
                "rejection_reason": document.rejection_reason,
                "uploaded_at": document.uploaded_at.isoformat(),
            } for document, organization in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }), 200


@_idempotent_route(
    "/auth/onboarding/admin/organizations/<organization_id>/documents/<document_id>/download",
    methods=["GET"],
)
@require_auth("manage:all_tenants")
def download_onboarding_evidence_review_document(organization_id: str, document_id: str):
    from pesaguard.modules.onboarding.formal_review import organization_has_current_formal_application

    with SessionLocal() as session:
        document = session.query(OnboardingEvidenceDocument).filter_by(
            id=document_id,
            organization_id=organization_id,
            is_current=True,
        ).filter(organization_has_current_formal_application(
            OnboardingEvidenceDocument.tenant_id,
            OnboardingEvidenceDocument.organization_id,
        )).first()
        if document is None:
            return _api_error("document_not_found", "The verification document could not be found.", 404)
        encrypted_payload = document.encrypted_content
        if document.object_key:
            try:
                from r2_storage import R2ObjectStore

                encrypted_payload = R2ObjectStore().get(document.object_key).decode("utf-8")
            except Exception:
                logger.exception("Onboarding evidence review download failed (document_id=%s).", document_id)
                return _api_error("document_unavailable", "The verification document could not be opened.", 503)
        try:
            content = base64.b64decode(decrypt_value(encrypted_payload), validate=True)
        except (ValueError, TypeError):
            logger.exception("Onboarding evidence review payload could not be decrypted (document_id=%s).", document_id)
            return _api_error("document_unavailable", "The verification document could not be opened.", 503)
        if hashlib.sha256(content).hexdigest() != document.content_sha256:
            return _api_error("document_integrity_failed", "The verification document failed its integrity check.", 409)
        response = send_file(
            BytesIO(content),
            mimetype=document.content_type,
            as_attachment=True,
            download_name=document.file_name,
            max_age=0,
        )
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


@_idempotent_route(
    "/auth/onboarding/admin/documents/<document_id>/review",
    methods=["POST"],
)
@require_auth("manage:all_tenants")
def review_onboarding_evidence_document(document_id: str):
    from pesaguard.modules.onboarding.formal_review import organization_has_current_formal_application

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"decision", "reason"}:
        return _api_error("invalid_document_review", "Check the document review decision and try again.", 400)
    decision = payload.get("decision")
    reason = payload.get("reason")
    if (
        decision not in {"verify", "request_reupload"}
        or not isinstance(reason, str)
        or len(reason.strip()) > 1000
        or (decision == "request_reupload" and not reason.strip())
    ):
        return _api_error("invalid_document_review", "Provide a valid decision and any required explanation.", 400)
    idempotency_key = str(request.headers.get("Idempotency-Key") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
        return _api_error("invalid_idempotency_key", "A valid Idempotency-Key is required.", 400)
    actor = getattr(g, "user", None)
    actor_id = str(getattr(actor, "user_id", "") or "").strip()
    if not actor_id:
        return _api_error("document_review_unavailable", "The document review could not be completed.", 403)
    try:
        with SessionLocal() as session:
            with session.begin():
                document = session.query(OnboardingEvidenceDocument).filter_by(
                    id=document_id,
                    is_current=True,
                    storage_status="stored",
                ).filter(organization_has_current_formal_application(
                    OnboardingEvidenceDocument.tenant_id,
                    OnboardingEvidenceDocument.organization_id,
                )).with_for_update().first()
                if document is None:
                    return _api_error("document_not_found", "The verification document could not be found.", 404)
                if document.storage_status != "stored":
                    return _api_error("document_not_reviewable", "This document is not securely stored.", 409)
                request_digest = hashlib.sha256(idempotency_key.encode()).hexdigest()
                if document.review_idempotency_key == request_digest:
                    same_decision = (
                        document.verification_status
                        == ("VERIFIED" if decision == "verify" else "REUPLOAD_REQUIRED")
                        and document.rejection_reason == (reason.strip() or None)
                    )
                    if same_decision:
                        return jsonify({
                            "document_id": document.id,
                            "status": document.verification_status,
                            "version": document.version,
                        }), 200
                    return _api_error("idempotency_key_reused", "Use a new request key for a different decision.", 409)
                if document.verification_status not in {
                    "UPLOADED", "UNDER_REVIEW", "REUPLOAD_REQUIRED", "REJECTED",
                }:
                    return _api_error("document_not_reviewable", "This document cannot be reviewed in its current state.", 409)
                organization = session.query(Organization).filter_by(
                    id=document.organization_id,
                    tenant_id=document.tenant_id,
                ).with_for_update().first()
                if organization is None:
                    return _api_error("document_not_found", "The verification document could not be found.", 404)
                submission = session.query(OnboardingSubmission).filter_by(
                    tenant_id=document.tenant_id,
                    organization_id=document.organization_id,
                ).filter(OnboardingSubmission.application_status != "EXPIRED").order_by(
                    OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc(),
                ).with_for_update().first()
                if submission is None or submission.application_status not in {
                    "SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED",
                }:
                    return _api_error(
                        "document_review_not_allowed",
                        "Document verification is closed for this application.",
                        409,
                    )
                now = _now_utc()
                status = "VERIFIED" if decision == "verify" else "REUPLOAD_REQUIRED"
                customer_reason = reason.strip() or None
                document.verification_status = status
                document.reviewed_by_user_id = actor_id
                document.reviewed_at = now
                document.review_idempotency_key = request_digest
                document.rejection_reason = customer_reason
                if decision == "request_reupload" and submission is not None:
                    submission.application_status = "ACTION_REQUIRED"
                    submission.status = "needs_information"
                    submission.review_status = "action_required"
                    submission.customer_status_explanation = customer_reason
                    submission.assigned_reviewer_id = actor_id
                    submission.updated_at = now
                    workflow = session.query(OrganizationApproval).filter_by(
                        id=submission.activation_workflow_id,
                        tenant_id=document.tenant_id,
                        organization_id=document.organization_id,
                    ).with_for_update().first()
                    if workflow is not None:
                        workflow.status = "needs_information"
                        workflow.reason = customer_reason
                        workflow.approver_id = actor_id
                        workflow.reviewed_at = now
                    verification_request = session.query(OnboardingVerificationRequest).filter(
                        OnboardingVerificationRequest.tenant_id == document.tenant_id,
                        OnboardingVerificationRequest.organization_id == document.organization_id,
                        OnboardingVerificationRequest.status.in_({"REQUESTED", "SUBMITTED", "UNDER_REVIEW"}),
                    ).order_by(
                        OnboardingVerificationRequest.requested_at.desc(),
                    ).with_for_update().first()
                    requirements = verification_request.requirements if verification_request else None
                    if (
                        verification_request is not None
                        and isinstance(requirements, list)
                        and document.document_type in requirements
                    ):
                        verification_request.status = "REJECTED"
                        verification_request.customer_message = customer_reason or (
                            f"Please replace your {document.document_type.replace('_', ' ')} document."
                        )
                        verification_request.reviewer_user_id = actor_id
                        verification_request.reviewed_at = now
                _onboarding_event(
                    session,
                    tenant_id=document.tenant_id,
                    organization_id=document.organization_id,
                    submission_id=submission.id if submission else None,
                    event_type="onboarding_document_verified" if decision == "verify" else "onboarding_document_reupload_required",
                    idempotency_key=f"evidence-review:{document.id}:{request_digest}",
                    actor_user_id=actor_id,
                    from_status="UNDER_REVIEW",
                    to_status=status,
                    visibility="customer",
                    details={
                        "document_type": document.document_type,
                        "version": document.version,
                        **({"reason": customer_reason} if customer_reason else {}),
                    },
                )
                notification_user_id = document.user_id
                if document.assisted_case_id:
                    case = session.query(AssistedOnboardingCase).filter_by(
                        id=document.assisted_case_id,
                        tenant_id=document.tenant_id,
                        organization_id=document.organization_id,
                    ).first()
                    accepted_invitation = session.query(OrganizationInvitation).filter_by(
                        id=case.invitation_id if case else "",
                        tenant_id=document.tenant_id,
                        organization_id=document.organization_id,
                        status="accepted",
                        invitation_type="onboarding_admin",
                    ).first() if case and case.invitation_id else None
                    if accepted_invitation is not None:
                        notification_user_id = str(accepted_invitation.accepted_by_user_id or "").strip()
                    else:
                        account = session.query(UserAccount).filter_by(
                            id=document.user_id,
                            tenant_id=document.tenant_id,
                        ).first()
                        account_attributes = dict(account.attributes or {}) if account is not None else {}
                        if (
                            account_attributes.get("assisted_case_id") != document.assisted_case_id
                            or account_attributes.get("organization_id") != document.organization_id
                        ):
                            notification_user_id = ""
                if notification_user_id:
                    _onboarding_notify(
                        session,
                        tenant_id=document.tenant_id,
                        user_id=notification_user_id,
                        organization_id=document.organization_id,
                        notification_type="onboarding_document_review",
                        title="Document verified" if decision == "verify" else "Document update required",
                        message=(
                            f"Your {document.document_type.replace('_', ' ')} document was verified."
                            if decision == "verify"
                            else f"Please replace your {document.document_type.replace('_', ' ')} document. {customer_reason}"
                        ),
                        href="/onboarding/verification",
                        idempotency_key=f"evidence-review-notification:{document.id}:{request_digest}",
                    )
                if decision == "request_reupload":
                    owner = session.query(UserAccount).filter_by(
                        id=organization.owner_user_id,
                        tenant_id=document.tenant_id,
                        status="active",
                    ).one_or_none() if organization.owner_user_id else None
                    owner_attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
                    if (
                        owner is not None
                        and owner_attributes.get("email_verified") is True
                        and str(owner.email or "").strip()
                    ):
                        from communications.email_catalog import queue_catalog_email_for_account

                        application_id = (
                            submission.application_reference
                            if submission is not None
                            else organization.id
                        )
                        email_notification = queue_catalog_email_for_account(
                            session,
                            key="document_rejected",
                            tenant_id=document.tenant_id,
                            account=owner,
                            event_id=f"{document.id}:{request_digest[:16]}",
                            event_timestamp=now,
                            details={
                                "organization_name": organization.name,
                                "application_id": application_id,
                                "document_category": document.document_type.replace("_", " ").title(),
                                "document_filename": document.file_name,
                                "rejection_reason": customer_reason or "",
                                "verification_date": now,
                                "required_correction": customer_reason or "",
                                "replacement_instructions": (
                                    "Sign in to PesaGuard and upload a corrected document under the same category."
                                ),
                            },
                        )
                        if email_notification is None:
                            raise RuntimeError("The document review email could not be queued.")
                session.add(ActionAuditEntry(
                    id=f"audit_{uuid.uuid4().hex[:32]}",
                    tenant_id=document.tenant_id,
                    actor=actor_id,
                    action="onboarding.document_reviewed",
                    category="configuration",
                    outcome="success",
                    resource_type="organization_document",
                    resource_id=document.id,
                    details={
                        "document_type": document.document_type,
                        "version": document.version,
                        "decision": decision,
                    },
                    idempotency_key=f"onboarding.document-review:{document.id}:{request_digest}",
                    created_at=now,
                ))
                return jsonify({
                    "document_id": document.id,
                    "status": status,
                    "version": document.version,
                }), 200
    except RuntimeError:
        logger.exception("Onboarding evidence review email could not be queued (document_id=%s).", document_id)
        return _api_error("document_review_notification_failed", "The document review could not be completed. Retry safely.", 503)
    except SQLAlchemyError as error:
        logger.error(
            "Onboarding evidence review failed (document_id=%s error_type=%s).",
            document_id,
            type(error).__name__,
        )
        return _api_error("document_review_unavailable", "The document review could not be completed.", 503)


@_idempotent_route("/auth/onboarding/verification-documents", methods=["GET"])
@require_auth()
def list_onboarding_verification_documents():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        organization_id = _onboarding_organization_id(session, user_id, tenant_id)
        if organization_id is None:
            return _api_error("onboarding_workspace_unavailable", "Save your organization profile before managing verification documents.", 409)
        documents = session.query(OnboardingEvidenceDocument).filter_by(
            user_id=user_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            is_current=True,
        ).order_by(
            OnboardingEvidenceDocument.uploaded_at.asc(),
            OnboardingEvidenceDocument.id.asc(),
        ).all()
        legacy_documents = session.query(OnboardingEvidenceDocument).filter_by(
            user_id=user_id,
            tenant_id=tenant_id,
            organization_id=None,
            is_current=True,
        ).order_by(OnboardingEvidenceDocument.uploaded_at.asc()).all()
        for document in legacy_documents:
            document.organization_id = organization_id
        if legacy_documents:
            session.commit()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        attributes = dict(account.attributes or {}) if account is not None else {}
        case_id = str(attributes.get("assisted_case_id") or "").strip()
        case_documents = []
        if case_id:
            case = session.query(AssistedOnboardingCase).filter_by(
                id=case_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).first()
            if case is not None:
                case_documents = session.query(OnboardingEvidenceDocument).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    assisted_case_id=case_id,
                    is_current=True,
                ).order_by(OnboardingEvidenceDocument.uploaded_at.asc()).all()
        all_documents = {
            document.id: document
            for document in documents + legacy_documents + case_documents
        }
        return jsonify({
            "documents": [_serialize_onboarding_evidence(item) for item in all_documents.values()],
        }), 200


@_idempotent_route("/auth/onboarding/review/<organization_id>", methods=["GET"])
@require_auth()
def get_onboarding_review(organization_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        if account is None:
            return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
        attributes = dict(account.attributes or {})
        if str(attributes.get("organization_id") or "") != organization_id:
            return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).first()
        if organization is None:
            return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            active=True,
        ).first()
        if organization.owner_user_id != user_id and (
            membership is None or membership.role != "owner"
        ):
            return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
        identity = session.get(UserIdentity, user_id)
        display_name = (
            (identity.display_name if identity else None)
            or " ".join(filter(None, (identity.first_name, identity.last_name))) if identity else None
        ) or account.username
        try:
            data = _default_onboarding_data(account, display_name)
            data.update(_read_onboarding_draft(attributes))
        except (ValueError, TypeError):
            return _api_error("onboarding_draft_unavailable", "Saved onboarding data could not be loaded.", 500)

        verification = attributes.get("organization_verification", {})
        if not isinstance(verification, dict):
            verification = {}
        verification_status = str(verification.get("status") or "not_started").lower()
        try:
            required_documents = _required_onboarding_documents(data)
        except _OnboardingDocumentRequirementsConfigurationError:
            logger.exception("Onboarding document requirements configuration is invalid.")
            return _api_error(
                "document_requirements_unavailable",
                "Organization document requirements are temporarily unavailable.",
                503,
            )
        assisted_case_id = str(attributes.get("assisted_case_id") or "").strip()
        if assisted_case_id and session.query(AssistedOnboardingCase.id).filter_by(
            id=assisted_case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first() is None:
            assisted_case_id = ""
        evidence_owner_filter = OnboardingEvidenceDocument.user_id == user_id
        if assisted_case_id:
            evidence_owner_filter = or_(
                evidence_owner_filter,
                OnboardingEvidenceDocument.assisted_case_id == assisted_case_id,
            )
        documents = session.query(OnboardingEvidenceDocument).filter(
            OnboardingEvidenceDocument.tenant_id == tenant_id,
            evidence_owner_filter,
            OnboardingEvidenceDocument.is_current.is_(True),
            (
                (OnboardingEvidenceDocument.organization_id == organization_id)
                | (OnboardingEvidenceDocument.organization_id.is_(None))
            ),
        ).order_by(
            OnboardingEvidenceDocument.uploaded_at.asc(),
            OnboardingEvidenceDocument.id.asc(),
        ).all()
        uploaded_types = {
            document.document_type
            for document in documents
            if document.storage_status == "stored"
        }
        missing_documents = sorted(required_documents - uploaded_types)

        agreements = _configured_onboarding_agreements()
        expected_agreements = {
            agreement["id"]: agreement["version"]
            for agreement in agreements
            if agreement["required"] and agreement["available"]
        }
        review_document_snapshot = [{
            "id": document.id,
            "document_type": document.document_type,
            "version": document.version,
            "content_sha256": document.content_sha256,
            "file_name": document.file_name,
            "verification_status": document.verification_status,
            "uploaded_at": document.uploaded_at.isoformat(),
        } for document in documents if document.storage_status == "stored"]
        application_version = _onboarding_application_version(
            organization_id,
            data,
            expected_agreements,
            review_document_snapshot,
            {
                "verification_status": verification_status,
                "verification_policy_version": str(verification.get("policy_version") or ""),
                "mpesa_configuration": _onboarding_mpesa_application_state(
                    session,
                    tenant_id,
                    organization_id,
                ),
            },
        )
        missing_agreements = [
            agreement["id"]
            for agreement in agreements
            if agreement["required"] and not agreement["available"]
        ]
        required_profile_fields = {
            "organization_name": "Enter your organization name.",
            "organization_type": "Choose an organization type.",
            "registration_number": "Enter the business registration number.",
            "tax_identifier": "Enter the organization tax identifier.",
            "contact_phone": "Enter a valid contact phone number.",
            "region": "Enter the county or region.",
            "city": "Enter the town or city.",
            "physical_address": "Enter the physical address.",
            "business_email": "Enter a business contact email.",
            "workspace_name": "Enter a workspace name.",
            "workspace_slug": "Set a valid workspace identifier.",
        }
        missing_profile = [
            field for field in required_profile_fields
            if not str(data.get(field) or "").strip()
        ]
        blockers: list[dict[str, str]] = []
        if not attributes.get("email_verified", False):
            blockers.append({
                "code": "email_verification_required",
                "message": "Verify the administrator email before submitting.",
            })
        if missing_profile:
            blockers.extend({
                "code": "organization_profile_incomplete",
                "field": field,
                "message": required_profile_fields[field],
            } for field in missing_profile)
        if missing_documents:
            blockers.append({
                "code": "verification_documents_required",
                "message": "Upload all required organization documents before submitting.",
            })
        if verification_status not in {"review_required", "verified"}:
            blockers.append({
                "code": "organization_verification_required",
                "message": "Submit organization verification before sending the application.",
            })
        if missing_agreements:
            blockers.append({
                "code": "legal_documents_unavailable",
                "message": "Required legal documents are not published with confirmed versions yet.",
            })

        integrations = session.query(MpesaIntegration).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(MpesaIntegration.environment, MpesaIntegration.account_type).all()
        services_by_integration: dict[str, list[MpesaServiceConfiguration]] = {}
        service_rows = session.query(MpesaServiceConfiguration).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(MpesaServiceConfiguration.service_code.asc()).all()
        for service in service_rows:
            services_by_integration.setdefault(service.integration_id, []).append(service)
        mpesa_accounts = []
        for integration in integrations:
            shortcode = str(integration.shortcode or "")
            integration_services = services_by_integration.get(integration.id, [])
            callback_statuses = [
                str(service.callback_status or "not_configured").strip().lower()
                for service in integration_services
            ]
            if "received" in callback_statuses:
                integration_callback_status = "received"
            elif any(status in {"failed", "error", "unregistered"} for status in callback_statuses):
                integration_callback_status = "failed"
            elif "registered" in callback_statuses:
                integration_callback_status = "registered"
            else:
                integration_callback_status = callback_statuses[0] if callback_statuses else "not_configured"
            mpesa_accounts.append({
                "channel": integration.account_type.lower(),
                "environment": integration.environment,
                "shortcode_masked": ("*" * max(0, len(shortcode) - 2)) + shortcode[-2:],
                "status": str(integration.status or "unknown"),
                "callback_status": integration_callback_status,
                "services": [{
                    "code": service.service_code,
                    "status": str(service.operational_status or "unknown").lower(),
                    "enabled": bool(service.enabled),
                    "callback_status": str(service.callback_status or "unknown").lower(),
                } for service in services_by_integration.get(integration.id, [])],
            })
        configured_mpesa_providers = session.query(PaymentProvider).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider_type="mpesa",
        ).order_by(PaymentProvider.updated_at.desc()).all()
        integration_channels = {
            (integration.account_type, integration.environment)
            for integration in integrations
        }
        for provider in configured_mpesa_providers:
            account_configuration = provider.account_configuration or {}
            api_configuration = provider.api_configuration or {}
            account_type = str(account_configuration.get("account_type") or "PAYBILL")
            environment = str(api_configuration.get("environment") or "sandbox")
            if (account_type, environment) in integration_channels:
                continue
            shortcode = str(account_configuration.get("shortcode") or "")
            callback_status = str((provider.health_details or {}).get("callback_status") or "not_registered")
            is_configured = all(
                isinstance((provider.credentials or {}).get(field), dict)
                for field in ("consumer_key", "consumer_secret")
            )
            status = (
                "live_verified" if callback_status == "received" and environment == "production"
                else "sandbox_verified" if callback_status == "received"
                else "verification_failed" if provider.connection_status == "failed"
                else "pending_callback" if is_configured
                else "not_configured"
            )
            mpesa_accounts.append({
                "channel": "buy_goods" if account_type == "BUY_GOODS" else "paybill",
                "environment": environment if environment in {"sandbox", "production"} else "unknown",
                "shortcode_masked": f"••••{shortcode[-2:]}" if shortcode else "",
                "status": status,
                "callback_status": callback_status,
                "services": [],
            })
        active_members = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            active=True,
        ).count()
        pending_invitations = session.query(OrganizationInvitation).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            status="pending",
        ).count()
        existing_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first()
        submission_payload = None
        if existing_submission:
            workflow = session.query(OrganizationApproval).filter_by(
                id=existing_submission.activation_workflow_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).first()
            submission_payload = {
                "reference": existing_submission.application_reference,
                "status": getattr(existing_submission, "application_status", None) or _canonical_application_status(existing_submission.status),
                "legacy_status": existing_submission.status,
                "onboarding_method": getattr(existing_submission, "onboarding_method", None) or "SELF_SERVICE",
                "current_step": getattr(existing_submission, "current_step", None) or "review",
                "organization_verification_status": getattr(existing_submission, "organization_verification_status", None) or "NOT_STARTED",
                "provisioning_status": getattr(existing_submission, "provisioning_status", None) or "NOT_STARTED",
                "integration_status": getattr(existing_submission, "integration_status", None) or "NOT_CONFIGURED",
                "workflow_status": workflow.status if workflow else "unavailable",
                "submitted_at": existing_submission.submitted_at.isoformat()
                if existing_submission.submitted_at else None,
            }

        return jsonify({
            "onboarding_method": _onboarding_method_from_attributes(attributes),
            "organization": {
                "id": organization.id,
                "name": str(data.get("organization_name") or organization.name),
                "legal_name": str(data.get("legal_registered_name") or ""),
                "type": str(data.get("organization_type") or ""),
                "industry": str(data.get("industry") or ""),
                "registration_number": str(data.get("registration_number") or ""),
                "registration_status": str(data.get("registration_status") or ""),
                "tax_identifier": str(data.get("tax_identifier") or ""),
                "contact_phone": str(data.get("contact_phone") or ""),
                "business_email": str(data.get("business_email") or ""),
                "website": str(data.get("business_website") or ""),
                "address": {
                    "physical": str(data.get("physical_address") or ""),
                    "postal": str(data.get("postal_address") or ""),
                    "postal_code": str(data.get("postal_code") or ""),
                    "city": str(data.get("city") or ""),
                    "region": str(data.get("region") or ""),
                    "country": str(data.get("country") or "Kenya"),
                },
                "workspace_name": str(data.get("workspace_name") or organization.name),
                "workspace_slug": organization.slug,
                "currency": str(data.get("default_currency") or "KES"),
                "time_zone": str(data.get("time_zone") or "Africa/Nairobi"),
                "verification_status": verification_status,
            },
            "administrator": {
                "name": display_name,
                "email": account.email,
                "email_verified": bool(attributes.get("email_verified", False)),
                "role": membership.role if membership else "owner",
                "mfa_enabled": bool(account.mfa_enabled),
                "active_member_count": active_members,
                "pending_invitation_count": pending_invitations,
            },
            "documents": [{
                "id": document.id,
                "type": document.document_type,
                "file_name": document.file_name,
                "storage_status": document.storage_status,
                "required": document.document_type in required_documents,
                "uploaded_at": document.uploaded_at.isoformat(),
            } for document in documents],
            "required_documents": sorted(required_documents),
            "missing_documents": missing_documents,
            "verification": {
                "status": verification_status,
                "policy_version": str(verification.get("policy_version") or ""),
            },
            "mpesa": {
                "selected": "mpesa" in data.get("selected_source_ids", []),
                "configured": bool(mpesa_accounts),
                "accounts": mpesa_accounts,
            },
            "platform_services": _onboarding_platform_services(session),
            "agreements": agreements,
            "application_version": application_version,
            "blockers": blockers,
            "can_submit": not blockers,
            "application": submission_payload,
        }), 200


@_idempotent_route("/auth/onboarding/submissions", methods=["POST"])
@require_auth()
def submit_onboarding_application():
    from pesaguard.modules.onboarding.formal_review import applicant_delivery_explanation, pending_applicant_submission_delivery

    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    payload = request.get_json(silent=True)
    if (
        not isinstance(payload, dict)
        or set(payload) not in (
            {"organization_id", "agreements"},
            {"organization_id", "agreements", "confirmed_application_version"},
        )
        or not isinstance(payload.get("organization_id"), str)
        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", payload["organization_id"].strip())
        or not isinstance(payload.get("agreements"), list)
    ):
        return _api_error("invalid_application", "Refresh your application details and try again.", 400)
    confirmed_application_version = payload.get("confirmed_application_version")
    if confirmed_application_version is not None and (
        not isinstance(confirmed_application_version, str)
        or not re.fullmatch(r"[a-f0-9]{64}", confirmed_application_version)
    ):
        return _api_error(
            "invalid_applicant_confirmation",
            "Review your current application details and confirm before submitting.",
            400,
        )
    organization_id = payload["organization_id"].strip()
    idempotency_key = str(request.headers.get("Idempotency-Key", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
        return _api_error("invalid_idempotency_key", "Refresh and try again with a valid request key.", 400)

    submitted_agreements: dict[str, str] = {}
    for accepted in payload["agreements"]:
        if (
            not isinstance(accepted, dict)
            or set(accepted) != {"id", "version"}
            or not isinstance(accepted.get("id"), str)
            or not isinstance(accepted.get("version"), str)
            or accepted["id"] in submitted_agreements
        ):
            return _api_error("invalid_agreement_acceptance", "Select every current agreement before submitting.", 400)
        submitted_agreements[accepted["id"]] = accepted["version"]
    agreements = _configured_onboarding_agreements()
    if any(
        agreement["required"] and not agreement["available"]
        for agreement in agreements
    ):
        return _api_error(
            "legal_documents_unavailable",
            "The application cannot be submitted until all required legal documents have published versions.",
            503,
        )
    expected_agreements = {
        agreement["id"]: agreement["version"]
        for agreement in agreements
        if agreement["required"] and agreement["available"]
    }
    if submitted_agreements != expected_agreements:
        return _api_error(
            "agreement_acceptance_required",
            "Review and accept each current legal document before submitting.",
            400,
        )

    submission_id = ""
    submission_revision_id = ""
    application_reference = ""
    workflow_id = ""
    should_enqueue = False
    try:
        with SessionLocal() as session:
            with session.begin():
                account = session.query(UserAccount).filter_by(
                    id=user_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if account is None:
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                attributes = dict(account.attributes or {})
                is_assisted_application = _onboarding_method_from_attributes(attributes) == "ASSISTED"
                was_onboarding_completed = bool(attributes.get("onboarding_completed", False))
                if not attributes.get("email_verified", False):
                    return _api_error("email_verification_required", "Verify your administrator email before submitting.", 403)
                if str(attributes.get("organization_id") or "") != organization_id:
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                organization = session.query(Organization).filter_by(
                    id=organization_id,
                    tenant_id=tenant_id,
                    owner_user_id=user_id,
                ).with_for_update().first()
                if organization is None:
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                membership = session.query(OrganizationMembership).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    user_id=user_id,
                    active=True,
                ).with_for_update().first()
                if membership is not None and membership.role != "owner":
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)

                existing = session.query(OnboardingSubmission).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).with_for_update().order_by(OnboardingSubmission.created_at.desc()).first()
                was_action_required = bool(
                    existing
                    and (
                        existing.application_status == "ACTION_REQUIRED"
                        or existing.status == "needs_information"
                        or (
                            existing.status == "queue_failed"
                            and isinstance(existing.metadata_json, dict)
                            and existing.metadata_json.get("queue_failure_from_action_required") is True
                        )
                    )
                )
                if existing and (
                    getattr(existing, "application_status", None)
                    not in {"DRAFT", "INVITED", "IN_PROGRESS"}
                    and existing.status not in {"queue_failed", "needs_information"}
                ):
                    pending_delivery = pending_applicant_submission_delivery(session, existing)
                    if pending_delivery is not None:
                        return _api_error(
                            "application_submission_pending",
                            applicant_delivery_explanation(pending_delivery),
                            409,
                            {"application_reference": existing.application_reference},
                        )
                    return jsonify({
                        "application_reference": existing.application_reference,
                        "status": getattr(existing, "application_status", None) or _canonical_application_status(existing.status),
                        "legacy_status": existing.status,
                        "onboarding_method": getattr(existing, "onboarding_method", None) or "SELF_SERVICE",
                    }), 200

                agreements = _configured_onboarding_agreements()
                if any(
                    agreement["required"] and not agreement["available"]
                    for agreement in agreements
                ):
                    return _api_error(
                        "legal_documents_unavailable",
                        "The application cannot be submitted until all required legal documents have published versions.",
                        503,
                    )
                expected_agreements = {
                    agreement["id"]: agreement["version"]
                    for agreement in agreements
                    if agreement["required"] and agreement["available"]
                }
                if submitted_agreements != expected_agreements:
                    return _api_error(
                        "agreement_acceptance_required",
                        "Review and accept each current legal document before submitting.",
                        400,
                    )

                if attributes.get("onboarding_completed", False) and existing is None:
                    return _api_error("onboarding_already_completed", "Workspace setup is already complete.", 409)
                identity = session.get(UserIdentity, user_id)
                display_name = (
                    (identity.display_name if identity else None)
                    or " ".join(filter(None, (identity.first_name, identity.last_name))) if identity else None
                ) or account.username
                try:
                    data = _default_onboarding_data(account, display_name)
                    data.update(_read_onboarding_draft(attributes))
                except (ValueError, TypeError):
                    return _api_error("onboarding_draft_unavailable", "Saved onboarding data could not be loaded.", 500)
                issue = _validate_onboarding_data(data)
                if issue:
                    return _api_error("invalid_onboarding_data", issue["message"], 400, issue)
                required_fields = (
                    "organization_name", "organization_type", "registration_number",
                    "tax_identifier", "contact_phone", "region", "city",
                    "physical_address", "business_email", "workspace_name", "workspace_slug",
                )
                missing_field = next(
                    (field for field in required_fields if not str(data.get(field) or "").strip()),
                    None,
                )
                if missing_field:
                    return _api_error(
                        "invalid_onboarding_data",
                        "Complete the required organization details before submitting.",
                        400,
                        {"field": missing_field},
                    )
                verification = attributes.get("organization_verification", {})
                verification_status = (
                    str(verification.get("status") or "").strip().lower()
                    if isinstance(verification, dict) else ""
                )
                if verification_status not in {"review_required", "verified"}:
                    return _api_error(
                        "organization_verification_required",
                        "Submit organization verification before sending the application.",
                        409,
                    )
                try:
                    required_documents = _required_onboarding_documents(data)
                except _OnboardingDocumentRequirementsConfigurationError:
                    logger.exception("Onboarding document requirements configuration is invalid.")
                    return _api_error(
                        "document_requirements_unavailable",
                        "Organization document requirements are temporarily unavailable.",
                        503,
                    )
                assisted_case_id = str(attributes.get("assisted_case_id") or "").strip()
                if assisted_case_id and session.query(AssistedOnboardingCase.id).filter_by(
                    id=assisted_case_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).first() is None:
                    assisted_case_id = ""
                evidence_owner_filter = OnboardingEvidenceDocument.user_id == user_id
                if assisted_case_id:
                    evidence_owner_filter = or_(
                        evidence_owner_filter,
                        OnboardingEvidenceDocument.assisted_case_id == assisted_case_id,
                    )
                stored_documents = session.query(
                    OnboardingEvidenceDocument.document_type,
                    OnboardingEvidenceDocument.id,
                    OnboardingEvidenceDocument.version,
                    OnboardingEvidenceDocument.content_sha256,
                    OnboardingEvidenceDocument.file_name,
                    OnboardingEvidenceDocument.verification_status,
                    OnboardingEvidenceDocument.uploaded_at,
                ).filter(
                    OnboardingEvidenceDocument.tenant_id == tenant_id,
                    evidence_owner_filter,
                    OnboardingEvidenceDocument.storage_status == "stored",
                    OnboardingEvidenceDocument.is_current.is_(True),
                    (
                        (OnboardingEvidenceDocument.organization_id == organization_id)
                        | (OnboardingEvidenceDocument.organization_id.is_(None))
                    ),
                ).order_by(
                    OnboardingEvidenceDocument.uploaded_at.asc(),
                    OnboardingEvidenceDocument.id.asc(),
                ).all()
                missing_documents = sorted(
                    required_documents - {row[0] for row in stored_documents},
                )
                if missing_documents:
                    return _api_error(
                        "verification_documents_required",
                        "Upload all required organization documents before submitting.",
                        400,
                        {"field": "documents", "missing_document_types": missing_documents},
                    )

                submission_document_snapshot = [{
                    "id": row.id,
                    "document_type": row.document_type,
                    "version": row.version,
                    "content_sha256": row.content_sha256,
                    "file_name": row.file_name,
                    "verification_status": row.verification_status,
                    "uploaded_at": row.uploaded_at.isoformat(),
                } for row in stored_documents]
                mpesa_application_state = _onboarding_mpesa_application_state(
                    session,
                    tenant_id,
                    organization_id,
                )
                current_application_version = _onboarding_application_version(
                    organization_id,
                    data,
                    expected_agreements,
                    submission_document_snapshot,
                    {
                        "verification_status": verification_status,
                        "verification_policy_version": str(verification.get("policy_version") or ""),
                        "mpesa_configuration": mpesa_application_state,
                    },
                )
                if confirmed_application_version is None:
                    return _api_error(
                        "applicant_confirmation_required",
                        "Review and explicitly confirm the current application details before submission.",
                        409,
                    )
                if confirmed_application_version != current_application_version:
                    return _api_error(
                        "application_changed_since_confirmation",
                        "The application changed after your review. Review the latest details and confirm again.",
                        409,
                    )

                field_provenance = attributes.get("onboarding_field_provenance", {})
                if is_assisted_application and isinstance(field_provenance, dict):
                    for field, provenance in field_provenance.items():
                        if isinstance(provenance, dict):
                            provenance["business_confirmed"] = True
                            provenance["confirmed_at"] = _now_utc().isoformat()
                    attributes["onboarding_field_provenance"] = field_provenance
                    account.attributes = attributes

                now = _now_utc()
                mpesa_draft = data.get("mpesa_configuration_draft")
                mpesa_draft = mpesa_draft if isinstance(mpesa_draft, dict) else {}
                mpesa_configured = bool(
                    str(mpesa_draft.get("shortcode") or "").strip()
                    or mpesa_application_state
                )
                mpesa_selected = "mpesa" in data.get("selected_source_ids", [])
                integration_status = (
                    "CONFIGURED"
                    if mpesa_configured
                    else "NOT_CONFIGURED"
                    if mpesa_selected
                    else "SKIPPED"
                )
                onboarding_entry = attributes.get("onboarding_entry")
                if not isinstance(onboarding_entry, dict):
                    onboarding_entry = {}
                is_new_submission = existing is None
                if is_new_submission:
                    application_reference = f"PG-{now:%Y%m%d}-{uuid.uuid4().hex[:12].upper()}"
                    submission_id = f"onboard_submission_{uuid.uuid4().hex[:20]}"
                    workflow_id = f"approval_{uuid.uuid4().hex[:16]}"
                    workflow = OrganizationApproval(
                        id=workflow_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        request_type="onboarding_submission",
                        requested_by=user_id,
                        status="pending",
                        reason="Organization onboarding application submitted.",
                        approval_metadata={
                            "application_reference": application_reference,
                            "submission_id": submission_id,
                        },
                        created_at=now,
                    )
                    session.add(workflow)
                    existing = OnboardingSubmission(
                        id=submission_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        requested_by_user_id=user_id,
                        application_reference=application_reference,
                        onboarding_method=_onboarding_method_from_attributes(attributes),
                        application_status="SUBMITTED",
                        current_step="review",
                        organization_verification_status="SUBMITTED",
                        provisioning_status="NOT_STARTED",
                        integration_status=integration_status,
                        review_status="submitted",
                        customer_status_explanation="Your application was submitted and is awaiting review.",
                        invitation_id=(
                            str(attributes.get("invitation_id") or onboarding_entry.get("invitation_id") or "").strip()
                            or None
                        ),
                        assisted_case_id=(str(attributes.get("assisted_case_id") or "").strip() or None),
                        metadata_json={
                            "onboarding_method": _onboarding_method_from_attributes(attributes),
                        },
                        activation_workflow_id=workflow_id,
                        idempotency_key=idempotency_key,
                        status="queued",
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(existing)
                    session.flush()
                    for agreement in agreements:
                        if not agreement["required"] or not agreement["available"]:
                            continue
                        session.add(OnboardingAgreementAcceptance(
                            id=f"onboard_accept_{uuid.uuid4().hex[:20]}",
                            tenant_id=tenant_id,
                            organization_id=organization_id,
                            submission_id=submission_id,
                            agreement_id=agreement["id"],
                            title=agreement["title"],
                            version=agreement["version"],
                            document_url=agreement["url"],
                            accepted_by_user_id=user_id,
                            accepted_at=now,
                        ))
                else:
                    submission_id = existing.id
                    application_reference = existing.application_reference
                    workflow_id = existing.activation_workflow_id
                    workflow = session.query(OrganizationApproval).filter_by(
                        id=workflow_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                    ).with_for_update().first()
                    if workflow is None:
                        return _api_error("activation_workflow_unavailable", "The application could not be queued. Try again.", 503)
                    workflow.status = "pending"
                    workflow.reviewed_at = None
                    workflow.reason = "Organization onboarding application resubmitted for review."
                    existing.idempotency_key = hashlib.sha256(
                        f"{idempotency_key}\0{uuid.uuid4().hex}".encode("utf-8"),
                    ).hexdigest()
                    existing.status = "queued"
                    existing.application_status = "SUBMITTED"
                    existing.current_step = "review"
                    existing.review_status = "resubmitted"
                    existing.customer_status_explanation = "Your corrections were submitted and are being reviewed."
                    existing.organization_verification_status = "SUBMITTED"
                    existing.integration_status = integration_status
                    existing.provisioning_status = "NOT_STARTED"
                    existing.queue_job_id = None
                    existing.submitted_at = None
                    existing.updated_at = now
                    accepted_versions = {
                        (item.agreement_id, item.version)
                        for item in session.query(OnboardingAgreementAcceptance).filter_by(
                            tenant_id=tenant_id,
                            organization_id=organization_id,
                            submission_id=submission_id,
                        ).all()
                    }
                    for agreement in agreements:
                        if not agreement["required"] or not agreement["available"]:
                            continue
                        if (agreement["id"], agreement["version"]) not in accepted_versions:
                            session.add(OnboardingAgreementAcceptance(
                                id=f"onboard_accept_{uuid.uuid4().hex[:20]}",
                                tenant_id=tenant_id,
                                organization_id=organization_id,
                                submission_id=submission_id,
                                agreement_id=agreement["id"],
                                title=agreement["title"],
                                version=agreement["version"],
                                document_url=agreement["url"],
                                accepted_by_user_id=user_id,
                                accepted_at=now,
                            ))

                merged_data = dict(data)
                merged_data["terms_accepted"] = True
                revision_number = (
                    session.query(func.max(OnboardingSubmissionRevision.revision_number))
                    .filter_by(tenant_id=tenant_id, submission_id=submission_id)
                    .scalar()
                    or 0
                ) + 1
                submission_revision_id = f"onboard_revision_{uuid.uuid4().hex[:20]}"
                revision_snapshot = {
                    "revision_number": revision_number,
                    "submitted_at": now.isoformat(),
                    "application_version": current_application_version,
                    "onboarding_data": merged_data,
                    "agreements": expected_agreements,
                    "documents": submission_document_snapshot,
                    "applicant_confirmation": {
                        "applicant_user_id": user_id,
                        "application_version": current_application_version,
                        "confirmed_at": now.isoformat(),
                        "terms_versions": expected_agreements,
                    } if is_assisted_application else None,
                }
                session.add(OnboardingSubmissionRevision(
                    id=submission_revision_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    submission_id=submission_id,
                    revision_number=revision_number,
                    submitted_by_user_id=user_id,
                    idempotency_key=hashlib.sha256(idempotency_key.encode()).hexdigest(),
                    status="QUEUING",
                    encrypted_snapshot=encrypt_value(revision_snapshot),
                    created_at=now,
                ))
                submission_metadata = dict(existing.metadata_json or {})
                submission_metadata["applicant_receipt_revision_id"] = submission_revision_id
                existing.metadata_json = submission_metadata
                if is_assisted_application:
                    submission_metadata = dict(existing.metadata_json or {})
                    submission_metadata["applicant_confirmation"] = {
                        "applicant_user_id": user_id,
                        "application_version": current_application_version,
                        "confirmed_at": now.isoformat(),
                        "revision_number": revision_number,
                        "terms_versions": expected_agreements,
                    }
                    existing.metadata_json = submission_metadata
                    _onboarding_event(
                        session,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        submission_id=submission_id,
                        event_type="applicant_application_confirmed",
                        idempotency_key=(
                            f"applicant-confirmation:{submission_id}:"
                            f"{revision_number}:{current_application_version}"
                        ),
                        actor_user_id=user_id,
                        to_status="SUBMITTED",
                        visibility="customer",
                        details={
                            "application_version": current_application_version,
                            "revision_number": revision_number,
                            "terms_versions": expected_agreements,
                        },
                    )
                attributes["onboarding_data"] = encrypt_value(merged_data)
                attributes.update({
                    "organization_id": organization_id,
                    "onboarding_completed": was_onboarding_completed,
                    "onboarding_current_step": (
                        "complete" if was_onboarding_completed else "review"
                    ),
                    "onboarding_activation": (
                        dict(attributes.get("onboarding_activation") or {})
                        if was_onboarding_completed
                        else {
                            "status": "DRAFT",
                            "updated_at": now.isoformat(),
                        }
                    ),
                })
                completion = attributes.get("onboarding_completion")
                if not isinstance(completion, dict):
                    completion = {}
                completion.update({
                    "idempotency_key": idempotency_key,
                    "organization_id": organization_id,
                    "application_reference": application_reference,
                    "status": "QUEUING",
                })
                attributes["onboarding_completion"] = completion
                account.attributes = attributes
                if membership is None:
                    session.add(OrganizationMembership(
                        id=f"member_{uuid.uuid4().hex[:12]}",
                        tenant_id=tenant_id,
                        user_id=user_id,
                        organization_id=organization_id,
                        role="owner",
                        active=True,
                        created_at=now,
                    ))
                else:
                    membership.role = "owner"
                settings = dict(organization.settings or {})
                settings.update({
                    "default_currency": data.get("default_currency") or "KES",
                    "time_zone": data.get("time_zone") or "Africa/Nairobi",
                    "selected_source_ids": data.get("selected_source_ids", []),
                    "selected_service_ids": data.get("selected_service_ids", []),
                    "business_profile": {
                        "industry": str(data.get("industry") or "")[:100],
                        "organization_type": str(data.get("organization_type") or "")[:80],
                        "use_cases": [
                            item for item in data.get("use_cases", [])
                            if isinstance(item, str)
                        ][:20],
                    },
                })
                integrations = session.query(MpesaIntegration).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).order_by(MpesaIntegration.environment, MpesaIntegration.account_type).all()
                mpesa_providers = session.query(PaymentProvider).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider_type="mpesa",
                ).order_by(PaymentProvider.updated_at.desc()).all()
                integration_channels = {
                    (integration.account_type, integration.environment)
                    for integration in integrations
                }
                mpesa_accounts = [{
                    "channel": integration.account_type.lower(),
                    "environment": integration.environment,
                    "connection_status": integration.status
                    if integration.status in {"connected", "failed"}
                    else "unknown",
                } for integration in integrations]
                for provider in mpesa_providers:
                    account_configuration = provider.account_configuration or {}
                    api_configuration = provider.api_configuration or {}
                    account_type = str(account_configuration.get("account_type") or "PAYBILL")
                    environment = str(api_configuration.get("environment") or "sandbox")
                    if (account_type, environment) in integration_channels:
                        continue
                    connection_status = str(provider.connection_status or "unknown").lower()
                    mpesa_accounts.append({
                        "channel": "buy_goods" if account_type == "BUY_GOODS" else "paybill",
                        "environment": environment if environment in {"sandbox", "production"} else "unknown",
                        "connection_status": connection_status
                        if connection_status in {"connected", "failed", "pending"}
                        else "unknown",
                    })
                settings["dashboard_state"] = {
                    "currency": settings["default_currency"],
                    "time_zone": settings["time_zone"],
                    "mpesa": {
                        "configuration_status": "saved" if mpesa_accounts else "not_configured",
                        "accounts": mpesa_accounts,
                    },
                    "security_access": {
                        "owner_user_id": user_id,
                        "owner_role": "owner",
                        "owner_email_verified": True,
                        "mfa_enabled": bool(account.mfa_enabled),
                    },
                }
                organization.settings = settings
                if is_new_submission:
                    session.add(ActionAuditEntry(
                        id=f"audit_{uuid.uuid4().hex[:32]}",
                        tenant_id=tenant_id,
                        actor=user_id,
                        action="onboarding.application_submitted",
                        category="configuration",
                        outcome="success",
                        resource_type="organization",
                        resource_id=organization_id,
                        details={
                            "application_reference": application_reference,
                            "activation_workflow_id": workflow_id,
                        },
                        idempotency_key=f"onboarding.submission:{submission_id}",
                        created_at=now,
                    ))
                should_enqueue = True

        if not should_enqueue:
            return _api_error("application_submission_failed", "The application could not be submitted. Try again.", 503)
        from pesaguard.workers.onboarding.queue import enqueue_onboarding_submission

        queued = enqueue_onboarding_submission(
            tenant_id, organization_id, submission_id, revision_id=submission_revision_id,
        )
        if queued.get("status") != "queued" or not isinstance(queued.get("job_id"), str):
            with SessionLocal() as session:
                submission = session.query(OnboardingSubmission).filter_by(
                    id=submission_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).with_for_update().first()
                workflow = session.query(OrganizationApproval).filter_by(
                    id=workflow_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).with_for_update().first()
                if submission is not None:
                    submission.status = "queue_failed"
                    submission.updated_at = _now_utc()
                    submission_metadata = dict(submission.metadata_json or {})
                    submission_metadata["queue_failure_from_action_required"] = was_action_required
                    submission.metadata_json = submission_metadata
                revision = session.query(OnboardingSubmissionRevision).filter_by(
                    id=submission_revision_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    submission_id=submission_id,
                ).with_for_update().first()
                if revision is not None:
                    revision.status = "QUEUE_FAILED"
                if workflow is not None:
                    workflow.status = "cancelled"
                account = session.query(UserAccount).filter_by(
                    id=user_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if account is not None:
                    attributes = dict(account.attributes or {})
                    attributes["onboarding_completed"] = was_onboarding_completed
                    attributes["onboarding_current_step"] = (
                        "complete" if was_onboarding_completed else "review"
                    )
                    activation = attributes.get("onboarding_activation")
                    if not isinstance(activation, dict):
                        activation = {}
                    activation["status"] = (
                        "PENDING_VERIFICATION" if was_onboarding_completed else "DRAFT"
                    )
                    attributes["onboarding_activation"] = activation
                    completion = attributes.get("onboarding_completion")
                    if not isinstance(completion, dict):
                        completion = {}
                    completion["status"] = "QUEUE_FAILED"
                    attributes["onboarding_completion"] = completion
                    account.attributes = attributes
                session.commit()
            logger.error(
                "Onboarding application queueing failed (tenant_id=%s, organization_id=%s, application_reference=%s).",
                tenant_id,
                organization_id,
                application_reference,
            )
            return _api_error(
                "application_submission_unavailable",
                "Your application is saved, but could not yet be sent for review. Retry safely.",
                503,
            )
        with SessionLocal() as session:
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().first()
            if submission is None:
                return _api_error("application_submission_unavailable", "The application could not be confirmed. Retry safely.", 503)
            submission.queue_job_id = queued["job_id"]
            submission.updated_at = _now_utc()
            submission_metadata = dict(submission.metadata_json or {})
            submission_metadata.pop("queue_failure_from_action_required", None)
            submission.metadata_json = submission_metadata
            revision = session.query(OnboardingSubmissionRevision).filter_by(
                id=submission_revision_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
            ).with_for_update().first()
            if revision is None:
                return _api_error("application_submission_unavailable", "The application revision could not be confirmed. Retry safely.", 503)
            revision.status = "SUBMITTED"
            revision.queued_at = _now_utc()
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            queue_accepted_at = _now_utc()
            submission.status = "submitted"
            submission.submitted_at = queue_accepted_at
            if account is not None:
                attributes = dict(account.attributes or {})
                attributes["onboarding_completed"] = True
                attributes["onboarding_current_step"] = "complete"
                attributes["onboarding_activation"] = {
                    "status": "PENDING_VERIFICATION",
                    "completed_at": queue_accepted_at.isoformat(),
                }
                completion = attributes.get("onboarding_completion")
                if not isinstance(completion, dict):
                    completion = {}
                completion.update({
                    "status": "QUEUED",
                    "completed_at": queue_accepted_at.isoformat(),
                })
                attributes["onboarding_completion"] = completion
                account.attributes = attributes
            if organization is not None:
                settings = dict(organization.settings or {})
                saved_state = settings.get("onboarding_state")
                if not isinstance(saved_state, dict):
                    saved_state = {}
                saved_state.update({
                    "current_step": "complete",
                    "last_saved_at": queue_accepted_at.isoformat(),
                    "activation_status": "PENDING_VERIFICATION",
                })
                settings["onboarding_state"] = saved_state
                settings["activation"] = {
                    "status": "PENDING_VERIFICATION",
                    "completed_at": queue_accepted_at.isoformat(),
                }
                organization.settings = settings
                organization.status = "pending_verification"
                organization.updated_at = queue_accepted_at
            _onboarding_event(
                session,
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
                event_type="application_resubmitted" if was_action_required else "application_submitted",
                idempotency_key=(
                    f"application-resubmitted:{submission_id}:"
                    f"{hashlib.sha256(idempotency_key.encode('utf-8')).hexdigest()[:32]}"
                    if was_action_required
                    else f"application-submitted:{submission_id}"
                ),
                actor_user_id=user_id,
                from_status="ACTION_REQUIRED" if was_action_required else None,
                to_status="SUBMITTED",
                visibility="customer",
            )
            # Keep the accepted revision authoritative even when a notification cannot be queued.
            session.flush()
            if account is not None:
                try:
                    with session.begin_nested():
                        from api_core_jobs import queue_accepted_onboarding_receipt

                        queue_accepted_onboarding_receipt(session, submission, revision, account)
                except (SQLAlchemyError, ValueError, RuntimeError) as error:
                    logger.warning(
                        "Applicant receipt not queued during submission; RQ will retry it (error_type=%s).",
                        type(error).__name__,
                    )
            if account is not None and organization is not None:
                try:
                    with session.begin_nested():
                        identity = session.get(UserIdentity, user_id)
                        notified = _queue_onboarding_application_admin_notification(
                            session,
                            submission_id=submission_id,
                            application_reference=application_reference,
                            revision_number=revision_number,
                            organization=organization,
                            organization_name=str(data["organization_name"]),
                            account=account,
                            identity=identity,
                            submitted_at=queue_accepted_at,
                            document_count=len(stored_documents),
                        )
                    if not notified:
                        logger.warning("Application accepted with no eligible platform reviewer to notify.")
                except (SQLAlchemyError, ValueError, RuntimeError):
                    logger.exception("Reviewer notification could not be queued; the application remains submitted.")
            session.commit()
        return jsonify({
            "application_reference": application_reference,
            "status": "queued",
        }), 202
    except SQLAlchemyError:
        logger.exception(
            "Onboarding application persistence failed (user_id=%s, organization_id=%s).",
            user_id,
            organization_id,
        )
        return _api_error("application_submission_unavailable", "The application could not be submitted. Retry safely.", 503)


@_idempotent_route("/auth/onboarding/submission/<application_reference>", methods=["GET"])
@require_auth()
def get_onboarding_submission(application_reference: str):
    from pesaguard.modules.onboarding.formal_review import (
        applicant_delivery_explanation,
        applicant_status_during_delivery,
        pending_applicant_submission_delivery,
    )

    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        organization_id = str((account.attributes or {}).get("organization_id") or "") if account else ""
        if not account or not organization_id:
            return _api_error("application_not_found", "The application could not be found.", 404)
        query = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            application_reference=application_reference,
        )
        submission = query.first()
        if submission is None:
            return _api_error("application_not_found", "The application could not be found.", 404)
        workflow = session.query(OrganizationApproval).filter_by(
            id=submission.activation_workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first()
        acceptances = session.query(OnboardingAgreementAcceptance).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission.id,
        ).order_by(OnboardingAgreementAcceptance.accepted_at.asc()).all()
        decision = session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission.id,
        ).order_by(OnboardingApplicationDecision.decided_at.desc()).first()
        timeline_events = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission.id,
            visibility="customer",
        ).order_by(
            OnboardingTimelineEvent.created_at.asc(),
            OnboardingTimelineEvent.id.asc(),
        ).all()
        information_requests = session.query(OnboardingInformationRequest).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission.id,
        ).order_by(
            OnboardingInformationRequest.requested_at.asc(),
            OnboardingInformationRequest.id.asc(),
        ).all()
        delivery = pending_applicant_submission_delivery(session, submission)
        application_status = applicant_status_during_delivery(
            submission,
            delivery,
            previously_completed=(account.attributes or {}).get("onboarding_completed") is True,
        ) or submission.application_status
        is_rejected = application_status == "REJECTED"
        rejection_reason = None
        if is_rejected:
            rejection_reason = submission.customer_status_explanation
            if decision and decision.decision == "reject":
                rejection_reason = decision.customer_reason or rejection_reason
        appeal_deadline = (
            decision.appeal_deadline
            if is_rejected and decision and decision.decision == "reject"
            else None
        )
        if appeal_deadline and appeal_deadline.tzinfo is None:
            appeal_deadline = appeal_deadline.replace(tzinfo=timezone.utc)
        return jsonify({
            "application_reference": submission.application_reference,
            "status": application_status or _canonical_application_status(submission.status),
            "legacy_status": submission.status,
            "submission_delivery": delivery,
            "onboarding_method": getattr(submission, "onboarding_method", None) or "SELF_SERVICE",
            "current_step": getattr(submission, "current_step", None) or "review",
            "organization_verification_status": getattr(submission, "organization_verification_status", None) or "NOT_STARTED",
            "provisioning_status": getattr(submission, "provisioning_status", None) or "NOT_STARTED",
            "integration_status": getattr(submission, "integration_status", None) or "NOT_CONFIGURED",
            "customer_status_explanation": applicant_delivery_explanation(delivery) or submission.customer_status_explanation,
            "workflow_status": workflow.status if workflow else "unavailable",
            "submitted_at": submission.submitted_at.isoformat() if not delivery and submission.submitted_at else None,
            "updated_at": submission.updated_at.isoformat() if submission.updated_at else None,
            "decision_at": decision.decided_at.isoformat() if decision and decision.decided_at else None,
            "customer_reason": str(rejection_reason or "")[:2000] or None,
            "reapplication_allowed": bool(
                is_rejected and decision and decision.decision == "reject" and decision.reapplication_allowed
            ),
            "appeal_allowed": bool(
                is_rejected and decision and decision.decision == "reject" and decision.appeal_allowed
            ),
            "appeal_deadline": appeal_deadline.isoformat() if appeal_deadline else None,
            "review_message": (
                str(workflow.reason or "")[:2000]
                if submission.status == "needs_information" and workflow else None
            ),
            "timeline": [{
                "id": event.id,
                "event_type": event.event_type,
                "from_status": event.from_status,
                "to_status": event.to_status,
                "created_at": event.created_at.isoformat(),
                "customer_message": (
                    str((event.details or {}).get("reason") or "")[:2000] or None
                    if event.event_type in {"application_request_information", "application_reject"}
                    and isinstance(event.details, dict)
                    else None
                ),
            } for event in timeline_events],
            "information_requests": [
                _serialize_information_request(item) for item in information_requests
            ],
            "agreements": [{
                "id": item.agreement_id,
                "title": item.title,
                "version": item.version,
                "url": item.document_url,
                "accepted_at": item.accepted_at.isoformat(),
            } for item in acceptances],
        }), 200


@_idempotent_route("/auth/onboarding/information-requests/<request_id>/response", methods=["POST"])
@require_auth()
def submit_onboarding_information_request_response(request_id: str):
    payload = request.get_json(silent=True)
    if (
        not isinstance(payload, dict)
        or set(payload) != {"response"}
        or not isinstance(payload.get("response"), str)
        or not payload["response"].strip()
        or len(payload["response"].strip()) > 4000
    ):
        return _api_error(
            "invalid_information_request_response",
            "Enter a response of up to 4,000 characters.",
            400,
        )
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    try:
        with SessionLocal() as session:
            with session.begin():
                account = session.query(UserAccount).filter_by(
                    id=user_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if account is None:
                    return _api_error("information_request_not_found", "The requested information item was not found.", 404)
                information_request = session.query(OnboardingInformationRequest).filter_by(
                    id=request_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if information_request is None:
                    return _api_error("information_request_not_found", "The requested information item was not found.", 404)
                if information_request.status != "open":
                    return _api_error(
                        "information_request_not_open",
                        "This information item can no longer accept a response.",
                        409,
                    )
                organization = session.query(Organization).filter_by(
                    id=information_request.organization_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                submission = session.query(OnboardingSubmission).filter_by(
                    id=information_request.submission_id,
                    tenant_id=tenant_id,
                    organization_id=information_request.organization_id,
                    application_status="ACTION_REQUIRED",
                ).with_for_update().first()
                if organization is None or submission is None:
                    return _api_error(
                        "application_not_awaiting_information",
                        "The application is not currently awaiting information.",
                        409,
                    )
                is_business_member = organization.owner_user_id == user_id
                if not is_business_member:
                    membership = session.query(OrganizationMembership).filter_by(
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        user_id=user_id,
                        active=True,
                    ).with_for_update().first()
                    is_business_member = bool(
                        membership and membership.role == "owner"
                    )
                is_assigned_representative = False
                case = None
                if submission.assisted_case_id:
                    case = session.query(AssistedOnboardingCase).filter_by(
                        id=submission.assisted_case_id,
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                    ).with_for_update().first()
                    account_roles = AuthRBAC.normalize_roles(account.roles)
                    is_assigned_representative = bool(
                        information_request.responsible_party == "representative"
                        and account.status == "active"
                        and case
                        and case.assigned_to_user_id == user_id
                        and account_roles.intersection(ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES)
                    )
                if not is_business_member and not is_assigned_representative:
                    return _api_error("information_request_not_found", "The requested information item was not found.", 404)
                now = _now_utc()
                information_request.encrypted_response = encrypt_value({
                    "response": payload["response"].strip(),
                })
                information_request.status = "responded"
                information_request.responded_at = now
                _onboarding_event(
                    session,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    submission_id=submission.id,
                    event_type="application_information_request_responded",
                    idempotency_key=f"application-information-response:{information_request.id}:{now.isoformat()}",
                    actor_user_id=user_id,
                    from_status="open",
                    to_status="responded",
                    visibility="customer",
                    details={"information_request_id": information_request.id},
                )
                if case and case.assigned_to_user_id:
                    if user_id == case.assigned_to_user_id:
                        _onboarding_notify(
                            session,
                            tenant_id=tenant_id,
                            user_id=submission.requested_by_user_id,
                            organization_id=organization.id,
                            notification_type="assisted_information_request_response",
                            title="An information request was answered",
                            message="Your assigned representative submitted an update. Review the application when ready.",
                            href="/onboarding/status",
                            idempotency_key=f"information-response-notification:{information_request.id}:{now.isoformat()}",
                        )
                    else:
                        _onboarding_notify(
                            session,
                            tenant_id=tenant_id,
                            user_id=case.assigned_to_user_id,
                            organization_id=organization.id,
                            notification_type="assisted_information_request_response",
                            title="Applicant responded to an information request",
                            message="The applicant has submitted a response. Review it in the onboarding workspace.",
                            href=f"/assisted-onboarding?case={case.id}",
                            idempotency_key=f"information-response-notification:{information_request.id}:{now.isoformat()}",
                        )
                return jsonify({
                    "information_request": _serialize_information_request(information_request),
                }), 200
    except SQLAlchemyError:
        logger.exception(
            "Onboarding information response failed (request_id=%s).",
            request_id,
        )
        return _api_error(
            "information_request_response_unavailable",
            "The response could not be saved. Try again.",
            503,
        )


@_idempotent_route("/auth/onboarding/verification-documents", methods=["POST"])
@require_auth()
def upload_onboarding_verification_document():
    request.max_content_length = _MAX_ONBOARDING_EVIDENCE_BYTES + 1024 * 1024
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    document_type = str(request.form.get("document_type", "")).strip()
    upload = request.files.get("file")
    if document_type not in _ONBOARDING_DOCUMENT_TYPES:
        return _api_error("invalid_document_type", "Choose a supported organization evidence document type.", 400, {"field": "document_type"})
    validated_upload, upload_error = _validated_onboarding_evidence_upload(upload)
    if upload_error:
        return _api_error(upload_error[0], upload_error[1], upload_error[2], {"field": "file"})
    file_name, content_type, content = validated_upload
    with SessionLocal() as session:
        organization_id = _onboarding_organization_id(session, user_id, tenant_id)
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        attributes = dict(account.attributes or {}) if account is not None else {}
        case_id = str(attributes.get("assisted_case_id") or "").strip()
        if case_id and session.query(AssistedOnboardingCase.id).filter_by(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first() is None:
            return _api_error("assisted_case_unavailable", "The assisted onboarding case could not be found.", 409)
    if organization_id is None:
        return _api_error("onboarding_workspace_unavailable", "Save your organization profile before uploading verification documents.", 409)

    digest = hashlib.sha256(content).hexdigest()
    document_id = f"onboard_doc_{uuid.uuid4().hex[:16]}"
    object_key = None
    object_store = None
    try:
        encrypted_payload = encrypt_value(base64.b64encode(content).decode("ascii"))
        if os.getenv("PESAGUARD_DOCUMENT_STORAGE", "database").strip().lower() == "r2":
            validate_cloudflare_r2_environment(required=True)
            from r2_storage import R2ObjectStore, document_object_key

            object_key = document_object_key(
                tenant_id,
                user_id,
                document_id,
                file_name,
                organization_id=organization_id,
            )
            object_store = R2ObjectStore()
            object_store.put(
                object_key,
                encrypted_payload.encode("utf-8"),
                "application/octet-stream",
            )
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            if account is None:
                session.rollback()
                return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
            if case_id and session.query(AssistedOnboardingCase.id).filter_by(
                id=case_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().first() is None:
                session.rollback()
                return _api_error("assisted_case_unavailable", "The assisted onboarding case could not be found.", 409)
            previous_query = session.query(OnboardingEvidenceDocument).filter_by(
                tenant_id=tenant_id,
                document_type=document_type,
                is_current=True,
                assisted_case_id=case_id or None,
            )
            if not case_id:
                previous_query = previous_query.filter_by(user_id=user_id)
            previous_document = previous_query.with_for_update().first()
            if previous_document is not None and previous_document.organization_id not in {None, organization_id}:
                session.rollback()
                return _api_error("document_not_found", "The verification document could not be found.", 404)
            version_query = session.query(func.max(OnboardingEvidenceDocument.version)).filter_by(
                tenant_id=tenant_id,
                document_type=document_type,
                assisted_case_id=case_id or None,
            )
            if not case_id:
                version_query = version_query.filter_by(user_id=user_id)
            version = (version_query.scalar() or 0) + 1
            if previous_document is not None:
                previous_document.is_current = False
            document = OnboardingEvidenceDocument(
                id=document_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                assisted_case_id=case_id or None,
                user_id=user_id,
                document_type=document_type,
                version=version,
                is_current=True,
                verification_status="UPLOADED",
                file_name=file_name,
                content_type=content_type,
                size_bytes=len(content),
                content_sha256=digest,
                encrypted_content=encrypted_payload,
                object_key=object_key,
                storage_status="stored",
                uploaded_at=_now_utc(),
            )
            session.add(document)
            session.flush()
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one_or_none()
            submission = session.query(OnboardingSubmission).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).order_by(OnboardingSubmission.created_at.desc()).first()
            _onboarding_event(
                session,
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission.id if submission is not None else None,
                event_type="application_document_uploaded",
                idempotency_key=f"application-document-uploaded:{document.id}",
                actor_user_id=user_id,
                details={
                    "document_type": document.document_type,
                    "version": document.version,
                },
            )
            if organization is not None:
                _queue_onboarding_document_uploaded_email(session, document, organization)
            session.commit()
            session.refresh(document)
            return jsonify({"document": _serialize_onboarding_evidence(document)}), 201
    except _OnboardingEvidenceEmailQueueError:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Onboarding evidence notification cleanup failed (document_id=%s).", document_id)
        logger.exception("Onboarding evidence notification could not be queued (document_id=%s).", document_id)
        return _api_error("document_notification_failed", "The document could not be saved with its notification. Try again.", 503)
    except SQLAlchemyError:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Onboarding evidence cleanup failed (document_id=%s).", document_id)
        logger.exception("Onboarding evidence persistence failed (user_id=%s, document_type=%s).", user_id, document_type)
        return _api_error("document_storage_failed", "The document could not be stored securely. Try again.", 503)
    except Exception:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Onboarding evidence cleanup failed (document_id=%s).", document_id)
        logger.exception("Cloudflare R2 onboarding evidence upload failed (user_id=%s, document_type=%s).", user_id, document_type)
        return _api_error("document_storage_failed", "The document could not be stored securely. Try again.", 503)


@_idempotent_route(
    "/auth/onboarding/admin/assisted-cases/<case_id>/documents",
    methods=["GET"],
)
@require_auth("manage:all_tenants")
def list_assisted_case_evidence_documents(case_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "") or "").strip()
    with SessionLocal() as session:
        case, access_error = _assisted_case_document_access(
            session,
            principal,
            tenant_id=tenant_id,
            user_id=user_id,
            case_id=case_id,
        )
        if access_error is not None:
            return access_error
        documents = session.query(OnboardingEvidenceDocument).filter_by(
            tenant_id=tenant_id,
            assisted_case_id=case_id,
            organization_id=case.organization_id,
            is_current=True,
        ).order_by(OnboardingEvidenceDocument.uploaded_at.asc()).all()
        return jsonify({
            "items": [{
                "id": document.id,
                "document_type": document.document_type,
                "version": document.version,
                "file_name": document.file_name,
                "content_type": document.content_type,
                "size_bytes": document.size_bytes,
                "verification_status": document.verification_status,
                "rejection_reason": document.rejection_reason,
                "uploaded_at": document.uploaded_at.isoformat(),
            } for document in documents],
        }), 200


@_idempotent_route(
    "/auth/onboarding/admin/assisted-cases/<case_id>/documents",
    methods=["POST"],
)
@require_auth("manage:all_tenants")
def upload_assisted_case_evidence_document(case_id: str):
    request.max_content_length = _MAX_ONBOARDING_EVIDENCE_BYTES + 1024 * 1024
    principal = getattr(g, "user", None)
    actor_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "") or "").strip()
    if not actor_id or not tenant_id:
        return _api_error("assisted_case_document_forbidden", "The document could not be added to this case.", 403)
    with SessionLocal() as session:
        case, access_error = _assisted_case_document_access(
            session,
            principal,
            tenant_id=tenant_id,
            user_id=actor_id,
            case_id=case_id,
        )
        if access_error is not None:
            return access_error
        if not case.organization_id:
            return _api_error(
                "assisted_case_organization_required",
                "Create or associate the organization record before collecting documents.",
                409,
            )
        if not _assisted_case_can_collect_evidence(session, case):
            return _api_error(
                "assisted_case_documents_locked",
                "Documents can only be collected before submission or while information is requested.",
                409,
            )
        organization = session.query(Organization).filter_by(
            id=case.organization_id,
            tenant_id=tenant_id,
        ).first()
        if organization is None:
            return _api_error("assisted_case_organization_required", "The organization record could not be found.", 409)
        case_organization_id = case.organization_id

    document_type = str(request.form.get("document_type", "")).strip()
    if document_type not in _ONBOARDING_DOCUMENT_TYPES:
        return _api_error(
            "invalid_document_type",
            "Choose a supported organization evidence document type.",
            400,
            {"field": "document_type"},
        )
    validated_upload, upload_error = _validated_onboarding_evidence_upload(request.files.get("file"))
    if upload_error:
        return _api_error(upload_error[0], upload_error[1], upload_error[2], {"field": "file"})
    file_name, content_type, content = validated_upload

    digest = hashlib.sha256(content).hexdigest()
    encrypted_payload = encrypt_value(base64.b64encode(content).decode("ascii"))
    document_id = f"onboard_doc_{uuid.uuid4().hex[:16]}"
    object_key = None
    object_store = None
    try:
        if os.getenv("PESAGUARD_DOCUMENT_STORAGE", "database").strip().lower() == "r2":
            validate_cloudflare_r2_environment(required=True)
            from r2_storage import R2ObjectStore, document_object_key

            object_key = document_object_key(
                tenant_id,
                actor_id,
                document_id,
                file_name,
                organization_id=case_organization_id,
            )
            object_store = R2ObjectStore()
            object_store.put(
                object_key,
                encrypted_payload.encode("utf-8"),
                "application/octet-stream",
            )
        with SessionLocal() as session:
            with session.begin():
                case, access_error = _assisted_case_document_access(
                    session,
                    principal,
                    tenant_id=tenant_id,
                    user_id=actor_id,
                    case_id=case_id,
                    lock=True,
                )
                if access_error is not None:
                    error_payload = access_error[0].get_json()
                    error_code = (
                        error_payload.get("error", {}).get("code")
                        if isinstance(error_payload, dict)
                        and isinstance(error_payload.get("error"), dict)
                        else "assisted_case_document_forbidden"
                    )
                    raise _AssistedCaseEvidenceConflict(error_code)
                if case is None or not case.organization_id or case.organization_id != case_organization_id:
                    raise _AssistedCaseEvidenceConflict("assisted_case_not_found")
                if not _assisted_case_can_collect_evidence(session, case):
                    raise _AssistedCaseEvidenceConflict("assisted_case_documents_locked")
                previous = session.query(OnboardingEvidenceDocument).filter_by(
                    tenant_id=tenant_id,
                    assisted_case_id=case_id,
                    organization_id=case.organization_id,
                    document_type=document_type,
                    is_current=True,
                ).with_for_update().first()
                version = (
                    session.query(func.max(OnboardingEvidenceDocument.version))
                    .filter_by(
                        tenant_id=tenant_id,
                        assisted_case_id=case_id,
                        document_type=document_type,
                    )
                    .scalar()
                    or 0
                ) + 1
                if previous is not None:
                    previous.is_current = False
                document = OnboardingEvidenceDocument(
                    id=document_id,
                    tenant_id=tenant_id,
                    organization_id=case.organization_id,
                    assisted_case_id=case.id,
                    user_id=actor_id,
                    document_type=document_type,
                    version=version,
                    is_current=True,
                    verification_status="UPLOADED",
                    file_name=file_name,
                    content_type=content_type,
                    size_bytes=len(content),
                    content_sha256=digest,
                    encrypted_content=encrypted_payload,
                    object_key=object_key,
                    storage_status="stored",
                    uploaded_at=_now_utc(),
                )
                session.add(document)
                upload_organization = session.query(Organization).filter_by(
                    id=case.organization_id,
                    tenant_id=tenant_id,
                ).one_or_none()
                if upload_organization is not None:
                    _queue_onboarding_document_uploaded_email(session, document, upload_organization)
                if case.status in {"open", "information_collection"}:
                    case.status = "document_collection"
                case.updated_at = _now_utc()
                _onboarding_event(
                    session,
                    tenant_id=tenant_id,
                    organization_id=case.organization_id,
                    submission_id=None,
                    event_type="assisted_case_document_available",
                    idempotency_key=f"assisted-case-document:{document.id}",
                    actor_user_id=actor_id,
                    visibility="customer",
                    details={"document_type": document_type, "version": version},
                )
                accepted_invitation = session.query(OrganizationInvitation).filter_by(
                    id=case.invitation_id,
                    tenant_id=tenant_id,
                    organization_id=case.organization_id,
                    status="accepted",
                    invitation_type="onboarding_admin",
                ).first() if case.invitation_id else None
                invited_user_id = (
                    str(accepted_invitation.accepted_by_user_id or "").strip()
                    if accepted_invitation else ""
                )
                if invited_user_id:
                    _onboarding_notify(
                        session,
                        tenant_id=tenant_id,
                        user_id=invited_user_id,
                        organization_id=case.organization_id,
                        notification_type="assisted_case_document_available",
                        title="A document is ready to review",
                        message=f"PesaGuard Operations added a {document_type.replace('_', ' ')} document to your onboarding case.",
                        href="/onboarding/verification",
                        idempotency_key=f"assisted-case-document-notification:{document.id}",
                    )
                session.add(ActionAuditEntry(
                    id=f"audit_{uuid.uuid4().hex[:32]}",
                    tenant_id=tenant_id,
                    actor=actor_id,
                    action="assisted_onboarding.document_uploaded",
                    category="configuration",
                    outcome="success",
                    resource_type="organization_document",
                    resource_id=document.id,
                    details={
                        "case_id": case.id,
                        "organization_id": case.organization_id,
                        "document_type": document_type,
                        "version": version,
                    },
                    idempotency_key=f"assisted-onboarding.document-upload:{document.id}",
                    created_at=_now_utc(),
                ))
            return jsonify({"document": _serialize_onboarding_evidence(document)}), 201
    except _OnboardingEvidenceEmailQueueError:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Assisted onboarding evidence cleanup failed (document_id=%s).", document_id)
        logger.exception("Assisted onboarding evidence notification could not be queued (document_id=%s).", document_id)
        return _api_error(
            "document_notification_failed",
            "The document could not be saved with its notification. Try again.",
            503,
        )
    except _AssistedCaseEvidenceConflict as conflict:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Assisted onboarding evidence cleanup failed (document_id=%s).", document_id)
                return _api_error("document_storage_failed", "The document could not be stored securely. Try again.", 503)
        if conflict.code == "assisted_case_not_found":
            return _api_error("assisted_case_not_found", "The assisted onboarding case could not be found.", 404)
        if conflict.code == "document_assistance_not_authorized":
            return _api_error(
                "document_assistance_not_authorized",
                "The applicant must explicitly authorize representative document assistance first.",
                403,
            )
        if conflict.code == "authorization_unavailable":
            return _api_error(
                "authorization_unavailable",
                "Onboarding document access could not be verified. Try again.",
                503,
            )
        return _api_error(
            "assisted_case_documents_locked",
            "Documents can only be collected before submission or while information is requested.",
            409,
        )
    except SQLAlchemyError as error:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Assisted onboarding evidence cleanup failed (document_id=%s).", document_id)
        logger.error(
            "Assisted onboarding evidence persistence failed (case_id=%s error_type=%s).",
            case_id,
            type(error).__name__,
        )
        return _api_error("document_storage_failed", "The document could not be stored securely. Try again.", 503)
    except Exception as error:
        if object_store is not None and object_key:
            try:
                object_store.delete(object_key)
            except Exception:
                logger.exception("Assisted onboarding evidence cleanup failed (document_id=%s).", document_id)
        logger.error(
            "Assisted onboarding evidence storage failed (case_id=%s error_type=%s).",
            case_id,
            type(error).__name__,
        )
        return _api_error("document_storage_failed", "The document could not be stored securely. Try again.", 503)


@_idempotent_route("/auth/onboarding/verification-documents/<document_id>", methods=["DELETE"])
@require_auth()
def delete_onboarding_verification_document(document_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        organization_id = _onboarding_organization_id(session, user_id, tenant_id)
        document = session.query(OnboardingEvidenceDocument).filter_by(
            id=document_id, user_id=user_id, tenant_id=tenant_id,
        ).first()
        if document is None or organization_id is None or document.organization_id not in {None, organization_id}:
            return _api_error("document_not_found", "The verification document could not be found.", 404)
        if not document.is_current:
            return _api_error("document_not_found", "The verification document could not be found.", 404)
        if session.query(OnboardingSubmission.id).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first() is not None:
            return _api_error(
                "document_preserved_with_submission",
                "Submitted application evidence cannot be removed. Upload a replacement instead.",
                409,
            )
        if document.object_key:
            try:
                from r2_storage import R2ObjectStore

                R2ObjectStore().delete(document.object_key)
            except Exception:
                logger.exception("Cloudflare R2 document could not be deleted (document_id=%s).", document_id)
                return _api_error("document_storage_failed", "The document could not be deleted securely.", 503)
        session.delete(document)
        session.commit()
    return jsonify({"deleted": True}), 200


@_idempotent_route("/auth/onboarding/verification-documents/<document_id>/download", methods=["GET"])
@require_auth()
def download_onboarding_verification_document(document_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        organization_id = _onboarding_organization_id(session, user_id, tenant_id)
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        attributes = dict(account.attributes or {}) if account is not None else {}
        case_id = str(attributes.get("assisted_case_id") or "").strip()
        if case_id and session.query(AssistedOnboardingCase.id).filter_by(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).first() is None:
            case_id = ""
        document = session.query(OnboardingEvidenceDocument).filter_by(
            id=document_id,
            tenant_id=tenant_id,
        ).first()
        if (
            document is None
            or organization_id is None
            or document.organization_id not in {None, organization_id}
            or (document.user_id != user_id and document.assisted_case_id != case_id)
        ):
            return _api_error("document_not_found", "The verification document could not be found.", 404)
        encrypted_payload = document.encrypted_content
        if document.object_key:
            try:
                from r2_storage import R2ObjectStore

                encrypted_payload = R2ObjectStore().get(document.object_key).decode("utf-8")
            except Exception:
                logger.exception("Onboarding evidence download failed (document_id=%s).", document_id)
                return _api_error("document_storage_failed", "The document could not be retrieved securely.", 503)
        try:
            content = base64.b64decode(decrypt_value(encrypted_payload), validate=True)
        except (ValueError, TypeError):
            logger.exception("Onboarding evidence payload could not be decrypted (document_id=%s).", document_id)
            return _api_error("document_storage_failed", "The document could not be retrieved securely.", 503)
        response = send_file(
            BytesIO(content),
            mimetype=document.content_type,
            as_attachment=True,
            download_name=document.file_name,
            max_age=0,
        )
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


@_idempotent_route("/auth/onboarding/verification", methods=["GET"])
@require_auth()
def get_onboarding_verification_status():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is None:
            return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
        attributes = dict(account.attributes or {})
        verification = attributes.get("organization_verification", {})
        if not isinstance(verification, dict):
            verification = {}
        status = verification.get("status", "not_started")
        allowed_statuses = {"not_started", "pending", "in_progress", "verified", "rejected", "review_required", "verification_unavailable", "expired"}
        if status not in allowed_statuses:
            status = "not_started"
        checks = verification.get("checks")
        if not isinstance(checks, list):
            check_status = "passed" if status == "verified" else "pending" if status in {"pending", "in_progress"} else "not_started"
            checks = [{
                "type": "organization_evidence",
                "status": check_status,
                "required": True,
                "message": "Organization evidence review",
            }]
        return jsonify({
            "status": status,
            "policy_version": str(verification.get("policy_version") or "2026-01"),
            "checks": checks,
            "updated_at": verification.get("updated_at"),
            **({"job_id": verification["job_id"]} if isinstance(verification.get("job_id"), str) else {}),
            **({"reason_code": verification["reason_code"]} if isinstance(verification.get("reason_code"), str) else {}),
        }), 200


@_idempotent_route("/auth/onboarding/verification/submit", methods=["POST"])
@require_auth()
def submit_onboarding_verification():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    try:
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(
                id=user_id, tenant_id=tenant_id,
            ).with_for_update().first()
            if account is None:
                return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
            attributes = dict(account.attributes or {})
            existing_verification = attributes.get("organization_verification", {})
            if (
                isinstance(existing_verification, dict)
                and existing_verification.get("status") == "review_required"
                and isinstance(existing_verification.get("job_id"), str)
            ):
                return jsonify({
                    "status": "review_required",
                    "policy_version": str(existing_verification.get("policy_version") or "2026-01"),
                    "checks": existing_verification.get("checks", []),
                    "updated_at": existing_verification.get("updated_at"),
                    "job_id": existing_verification["job_id"],
                }), 200
            try:
                onboarding_data = _default_onboarding_data(account, account.username)
                onboarding_data.update(_read_onboarding_draft(attributes))
            except (ValueError, TypeError):
                return _api_error("onboarding_draft_unavailable", "Saved onboarding data could not be loaded.", 500)
            try:
                required_docs = _required_onboarding_documents(onboarding_data)
            except _OnboardingDocumentRequirementsConfigurationError:
                logger.exception("Onboarding document requirements configuration is invalid.")
                return _api_error(
                    "document_requirements_unavailable",
                    "Organization document requirements are temporarily unavailable.",
                    503,
                )
            organization_id = _onboarding_organization_id(session, user_id, tenant_id)
            if organization_id is None:
                return _api_error(
                    "organization_not_found",
                    "An authorized organization could not be resolved for verification.",
                    409,
                )
            documents = session.query(OnboardingEvidenceDocument.document_type).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization_id,
                storage_status="stored",
                is_current=True,
            ).all()
            available_docs = {row[0] for row in documents}
            missing = sorted(required_docs - available_docs)
            if missing:
                return _api_error(
                    "verification_documents_required",
                    "Upload the required organization verification documents before submitting.",
                    400,
                    {"field": "documents", "missing_document_types": missing},
                )
            if not onboarding_data.get("organization_name", "").strip() or not onboarding_data.get("registration_number", "").strip():
                return _api_error(
                    "organization_profile_incomplete",
                    "Complete the organization name and registration number before submitting verification.",
                    400,
                    {"field": "organization_name"},
                )
            submitted_at = _now_utc().isoformat()
            attributes["organization_verification"] = {
                "status": "review_required",
                "policy_version": "2026-01",
                "checks": [{
                    "type": "organization_evidence",
                    "status": "review_required",
                    "required": True,
                    "message": "Organization evidence is ready for review after you submit your application.",
                }],
                "created_at": submitted_at,
                "updated_at": submitted_at,
                "job_id": f"verify_{uuid.uuid4().hex[:16]}",
            }
            account.attributes = attributes
            session.commit()
            return jsonify({
                "status": "review_required",
                "policy_version": "2026-01",
                "checks": attributes["organization_verification"]["checks"],
                "updated_at": attributes["organization_verification"]["updated_at"],
                "job_id": attributes["organization_verification"]["job_id"],
            }), 200
    except SQLAlchemyError:
        logger.exception("Organization verification submission failed (user_id=%s).", user_id)
        return _api_error("verification_submission_failed", "Organization verification could not be submitted. Try again.", 503)


def _submitted_onboarding_verification_accounts(session, tenant_id: str):
    from pesaguard.modules.onboarding.formal_review import organization_has_current_formal_application

    return session.query(UserAccount).filter_by(tenant_id=tenant_id).filter(
        organization_has_current_formal_application(
            UserAccount.tenant_id, UserAccount.attributes["organization_id"].as_string(),
        ),
    )


def _find_onboarding_review_job(session, tenant_id: str, job_id: str, *, lock: bool = False):
    query = _submitted_onboarding_verification_accounts(session, tenant_id)
    if lock:
        query = query.with_for_update()
    for account in query.all():
        attributes = dict(account.attributes or {})
        verification = attributes.get("organization_verification", {})
        if isinstance(verification, dict) and verification.get("job_id") == job_id:
            return account, attributes, verification
    return None, {}, {}


@_idempotent_route("/auth/review/onboarding-verification", methods=["GET"])
@require_auth("manage:all_tenants")
def list_onboarding_verification_reviews():
    principal = getattr(g, "user", None)
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return _api_error("invalid_pagination", "Use a valid review queue limit and offset.", 400)
    items = []
    with SessionLocal() as session:
        for account in _submitted_onboarding_verification_accounts(session, tenant_id).all():
            attributes = dict(account.attributes or {})
            verification = attributes.get("organization_verification", {})
            if not isinstance(verification, dict) or verification.get("status") != "review_required":
                continue
            job_id = verification.get("job_id")
            if not isinstance(job_id, str) or not job_id.strip():
                continue
            try:
                data = _default_onboarding_data(account, account.username)
                data.update(_read_onboarding_draft(attributes))
            except (ValueError, TypeError):
                logger.exception("Review queue contains an unreadable onboarding draft (user_id=%s).", account.id)
                continue
            items.append({
                "job_id": job_id,
                "organization_name": data.get("organization_name", ""),
                "status": "review_required",
                "reason_code": verification.get("reason_code"),
                "submitted_at": verification.get("created_at") or verification.get("updated_at"),
                "_sort_key": verification.get("created_at") or verification.get("updated_at") or "",
            })
    items.sort(key=lambda item: item["_sort_key"], reverse=True)
    page = items[offset:offset + limit]
    for item in page:
        item.pop("_sort_key", None)
    return jsonify({"items": page, "limit": limit, "offset": offset}), 200


@_idempotent_route("/auth/review/onboarding-verification/<job_id>", methods=["GET"])
@require_auth("manage:all_tenants")
def get_onboarding_verification_review(job_id: str):
    principal = getattr(g, "user", None)
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account, attributes, verification = _find_onboarding_review_job(session, tenant_id, job_id)
        if account is None:
            return _api_error("verification_job_not_found", "The verification review could not be found.", 404)
        if verification.get("status") != "review_required":
            return _api_error("verification_job_not_reviewable", "This verification review is no longer pending.", 409)
        try:
            data = _default_onboarding_data(account, account.username)
            data.update(_read_onboarding_draft(attributes))
        except (ValueError, TypeError):
            return _api_error("onboarding_draft_unavailable", "Verification details could not be loaded.", 500)
        documents = session.query(OnboardingEvidenceDocument).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            is_current=True,
        ).order_by(OnboardingEvidenceDocument.uploaded_at.asc()).all()
        integrity_status = "passed"
        for document in documents:
            try:
                encrypted_payload = document.encrypted_content
                if document.object_key:
                    from r2_storage import R2ObjectStore
                    encrypted_payload = R2ObjectStore().get(document.object_key).decode("utf-8")
                document_content = base64.b64decode(
                    decrypt_value(encrypted_payload),
                    validate=True,
                )
            except (ValueError, TypeError):
                integrity_status = "review_required"
                break
            if hashlib.sha256(document_content).hexdigest() != document.content_sha256:
                integrity_status = "review_required"
                break
        return jsonify({
            "job_id": job_id,
            "status": "review_required",
            "integrity_status": integrity_status,
            "reason_code": verification.get("reason_code"),
            "created_at": verification.get("created_at"),
            "updated_at": verification.get("updated_at"),
            "verification_checks": [{
                "type": "organization_evidence",
                "status": "review_required",
                "reason_code": str(verification.get("reason_code") or "awaiting_review"),
            }],
            "profile": {
                "organization_name": data.get("organization_name", ""),
                "legal_registered_name": data.get("legal_registered_name", ""),
                "organization_type": data.get("organization_type", ""),
                "registration_status": data.get("registration_status", ""),
                "registration_number": data.get("registration_number", ""),
                "registration_country": data.get("registration_country", ""),
                "registration_authority": data.get("registration_authority", ""),
                "tax_identifier": data.get("tax_identifier", ""),
                "license_sector": data.get("license_sector", "not_applicable"),
                "industry": data.get("industry", ""),
                "verification_people": data.get("verification_people", []),
                "ownership_records": data.get("ownership_records", []),
                "authorized_representatives": data.get("authorized_representatives", []),
            },
            "documents": [{
                "id": item.id,
                "document_type": item.document_type,
                "file_name": item.file_name,
                "content_type": item.content_type,
                "size_bytes": item.size_bytes,
                "content_sha256": item.content_sha256,
                "uploaded_at": item.uploaded_at.isoformat(),
            } for item in documents],
        }), 200


@_idempotent_route(
    "/auth/review/onboarding-verification/<job_id>/documents/<document_id>",
    methods=["GET"],
)
@require_auth("manage:all_tenants")
def download_onboarding_verification_review_document(job_id: str, document_id: str):
    principal = getattr(g, "user", None)
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account, _attributes, verification = _find_onboarding_review_job(session, tenant_id, job_id)
        if account is None or verification.get("status") != "review_required":
            return _api_error("verification_job_not_found", "The verification review could not be found.", 404)
        document = session.query(OnboardingEvidenceDocument).filter_by(
            id=document_id, tenant_id=tenant_id, user_id=account.id,
        ).first()
        if document is None:
            return _api_error("document_not_found", "The verification document could not be found.", 404)
        if document.object_key:
            try:
                from r2_storage import R2ObjectStore

                encrypted_payload = R2ObjectStore().get(document.object_key).decode("utf-8")
            except Exception:
                logger.exception("Cloudflare R2 document could not be read (document_id=%s).", document_id)
                return _api_error("document_unavailable", "The verification document could not be opened.", 503)
        else:
            encrypted_payload = document.encrypted_content
        try:
            content = base64.b64decode(decrypt_value(encrypted_payload), validate=True)
        except (ValueError, TypeError):
            logger.exception("Stored onboarding evidence could not be decrypted (document_id=%s).", document_id)
            return _api_error("document_unavailable", "The verification document could not be opened.", 500)
        if hashlib.sha256(content).hexdigest() != document.content_sha256:
            logger.error("Stored onboarding evidence failed its integrity check (document_id=%s).", document_id)
            return _api_error("document_integrity_failed", "The verification document failed its integrity check.", 409)
        response = Response(content, mimetype=document.content_type)
        response.headers["Content-Disposition"] = f'attachment; filename="{secure_filename(document.file_name)}"'
        response.headers["Cache-Control"] = "no-store"
        return response


@_idempotent_route("/auth/review/onboarding-verification/<job_id>", methods=["POST"])
@require_auth("manage:all_tenants")
def decide_onboarding_verification_review(job_id: str):
    principal = getattr(g, "user", None)
    reviewer_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    payload = request.get_json(silent=True) or {}
    decision = payload.get("decision")
    reason = str(payload.get("reason") or "").strip()
    idempotency_key = str(request.headers.get("Idempotency-Key", "")).strip()
    if decision not in {"approve", "reject"} or not reason or len(reason) > 1000:
        return _api_error("invalid_verification_decision", "Choose approve or reject and provide a valid reason.", 400)
    if not idempotency_key or len(idempotency_key) > 128 or not re.fullmatch(r"[A-Za-z0-9._:-]+", idempotency_key):
        return _api_error("invalid_idempotency_key", "A valid Idempotency-Key header is required.", 400)
    verification_email: VerificationStatusEmail | None = None
    try:
        with SessionLocal() as session:
            account, attributes, verification = _find_onboarding_review_job(
                session, tenant_id, job_id, lock=True,
            )
            if account is None:
                return _api_error("verification_job_not_found", "The verification review could not be found.", 404)
            prior = verification.get("review_decision")
            if isinstance(prior, dict):
                if prior.get("idempotency_key") != idempotency_key:
                    return _api_error("verification_already_decided", "This verification review has already been decided.", 409)
                if prior.get("decision") != decision or prior.get("reason") != reason:
                    return _api_error("idempotency_key_reused", "Use a new Idempotency-Key for a different review decision.", 409)
                return jsonify({
                    "job_id": job_id,
                    "status": prior["status"],
                    "review_id": prior["review_id"],
                    "updated_at": prior["updated_at"],
                }), 200
            if verification.get("status") != "review_required":
                return _api_error("verification_job_not_reviewable", "This verification review is no longer pending.", 409)
            status = "verified" if decision == "approve" else "rejected"
            updated_at = _now_utc().isoformat()
            review_id = f"review_{uuid.uuid4().hex[:16]}"
            verification.update({
                "status": status,
                "reason_code": None if decision == "approve" else "reviewer_rejected",
                "updated_at": updated_at,
                "review_decision": {
                    "idempotency_key": idempotency_key,
                    "decision": decision,
                    "status": status,
                    "review_id": review_id,
                    "reviewer_id": reviewer_id,
                    "reason": reason,
                    "updated_at": updated_at,
                },
                "checks": [{
                    "type": "organization_evidence",
                    "status": "passed" if decision == "approve" else "failed",
                    "required": True,
                    "message": "Organization evidence review completed.",
                }],
            })
            attributes["organization_verification"] = verification
            account.attributes = dict(attributes)
            flag_modified(account, "attributes")
            organization_id = _onboarding_organization_id(session, account.id, tenant_id)
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).first() if organization_id else None
            activation_status = "PENDING_VERIFICATION"
            if organization is not None:
                submission = session.query(OnboardingSubmission).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                ).order_by(OnboardingSubmission.created_at.desc()).first()
                application_approved = submission is not None and (
                    submission.application_status in {"APPROVED", "ACTIVE"}
                    or submission.status == "approved"
                )
                if submission is not None:
                    submission.organization_verification_status = status.upper()
                if status == "verified" and application_approved:
                    from pesaguard_backend_pipeline.onboarding_workflow_routes import _activate_workspace

                    submission.provisioning_status = "PROVISIONING"
                    activation_status = (
                        "ACTIVE"
                        if _activate_workspace(session, submission, reviewer_id)
                        else "PENDING_PROVISIONING"
                    )
                elif status == "verified":
                    activation_status = "PENDING_APPROVAL"
                elif status == "rejected":
                    activation_status = "VERIFICATION_REJECTED"
                previous_organization_status = organization.status
                organization.status = (
                    "active" if activation_status == "ACTIVE"
                    else "rejected" if activation_status == "VERIFICATION_REJECTED"
                    else "pending_provisioning" if activation_status == "PENDING_PROVISIONING"
                    else "pending_approval" if activation_status == "PENDING_APPROVAL"
                    else "pending_verification"
                )
                if (
                    activation_status == "PENDING_APPROVAL"
                    and previous_organization_status != "pending_approval"
                ):
                    session.add(TenantLifecycleEvent(
                        id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        event_type="approval_required",
                        reason="Organization verification is complete; application approval is still required.",
                        actor_user_id=reviewer_id,
                        created_at=_now_utc(),
                    ))
                organization_settings = dict(organization.settings or {})
                activation = {
                    "status": activation_status,
                    "updated_at": updated_at,
                }
                if activation_status == "ACTIVE":
                    activation.update({
                        "activated_at": updated_at,
                        "activated_by_user_id": account.id,
                    })
                organization_settings["activation"] = activation
                onboarding_state = organization_settings.get("onboarding_state")
                if isinstance(onboarding_state, dict):
                    onboarding_state = dict(onboarding_state)
                    onboarding_state["activation_status"] = activation_status
                    if attributes.get("onboarding_completed"):
                        onboarding_state["current_step"] = "complete"
                    organization_settings["onboarding_state"] = onboarding_state
                organization.settings = organization_settings
                if attributes.get("onboarding_completed"):
                    attributes["onboarding_activation"] = {
                        "status": activation_status,
                        "updated_at": updated_at,
                        **(
                            {"activated_at": updated_at}
                            if activation_status == "ACTIVE" else {}
                        ),
                    }
                    account.attributes = dict(attributes)
                    flag_modified(account, "attributes")
                account_attributes = account.attributes if isinstance(account.attributes, dict) else {}
                if (
                    activation_status == "ACTIVE"
                    and account_attributes.get("email_verified") is True
                    and str(account.email or "").strip()
                    and not _enqueue_workspace_activation_email(
                        session,
                        organization=organization,
                        owner=account,
                        event_timestamp=updated_at,
                    )
                ):
                    raise RuntimeError("Workspace activation email could not be queued.")
            recipient = str(account.email or "").strip().lower()
            if recipient and organization is not None:
                verification_email = {
                    "template": "verification_status",
                    "to": recipient,
                    "organization_id": organization.id,
                    "event_id": review_id,
                    "organization_name": organization.name,
                    "status": status.upper(),
                    "dashboard_url": app_url("/dashboard"),
                }
            session.commit()
        if verification_email is not None:
            result = dispatch_email_template(verification_email)
            if not result.ok:
                logger.error(
                    "Organization verification update email was not accepted (review_id=%s, error_code=%s).",
                    review_id,
                    result.error_code or "EMAIL_DELIVERY_FAILED",
                )
        return jsonify({
            "job_id": job_id,
            "status": status,
            "review_id": review_id,
            "updated_at": updated_at,
        }), 200
    except RuntimeError:
        logger.exception("Organization verification activation email could not be queued (job_id=%s).", job_id)
        return _api_error("activation_email_queue_failed", "The verification decision could not be saved. Retry safely.", 503)
    except SQLAlchemyError:
        logger.exception("Organization verification decision failed (job_id=%s).", job_id)
        return _api_error("verification_decision_failed", "The verification decision could not be saved. Retry safely.", 503)


@_idempotent_route("/auth/onboarding/kra-pin/verify", methods=["POST"])
@require_auth()
def verify_onboarding_kra_pin():
    return _api_error(
        "kra_verification_unavailable",
        "KRA PIN verification is currently unavailable. Please contact support.",
        503,
    )


@_idempotent_route("/auth/onboarding/representative-draft/<case_id>", methods=["GET"])
@require_auth()
def get_representative_assisted_onboarding_draft(case_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        assigned = _assigned_assisted_case_for_representative(
            session,
            tenant_id=tenant_id,
            user_id=user_id,
            case_id=case_id,
        )
        if assigned is None:
            return _api_error("assisted_case_not_found", "The assigned onboarding case could not be found.", 404)
        _representative_account, case, organization = assigned
        account = session.query(UserAccount).filter_by(
            id=organization.owner_user_id,
            tenant_id=tenant_id,
            status="active",
        ).first()
        if account is None:
            return _api_error("applicant_account_not_ready", "The applicant must activate and verify their account first.", 409)
        attributes = dict(account.attributes or {})
        if (
            not attributes.get("email_verified", False)
            or str(attributes.get("onboarding_method") or "").upper() != "ASSISTED"
            or str(attributes.get("organization_id") or "") != organization.id
        ):
            return _api_error("applicant_account_not_ready", "The applicant must activate and verify their account first.", 409)
        identity = session.get(UserIdentity, account.id)
        display_name = (
            (identity.display_name if identity else None)
            or " ".join(filter(None, (identity.first_name, identity.last_name))) if identity else None
        ) or account.username
        try:
            data = _default_onboarding_data(account, display_name)
            data.update(_read_onboarding_draft(attributes))
        except (ValueError, TypeError):
            logger.exception(
                "Assisted onboarding draft is unreadable (case_id=%s).",
                case_id,
            )
            return _api_error("onboarding_draft_unavailable", "The saved applicant draft could not be loaded.", 500)
        allowed_fields = _ONBOARDING_ORGANIZATION_FIELDS | {
            "use_cases",
            "monthly_volume",
            "payment_source",
            "record_source",
            "selected_source_ids",
            "verification_people",
            "ownership_records",
            "authorized_representatives",
            "submitter_is_director",
            "license_sector",
        }
        safe_data = {key: value for key, value in data.items() if key in allowed_fields}
        people = safe_data.get("verification_people")
        if isinstance(people, list):
            safe_data["verification_people"] = [
                {
                    key: value
                    for key, value in person.items()
                    if key not in {"id_number", "idNumber"}
                }
                for person in people
                if isinstance(person, dict)
            ]
        field_provenance = attributes.get("onboarding_field_provenance", {})
        safe_provenance = {}
        if isinstance(field_provenance, dict):
            for field, value in field_provenance.items():
                if field in allowed_fields and isinstance(value, dict):
                    safe_provenance[field] = {
                        "entry_method": value.get("entry_method"),
                        "entered_at": value.get("entered_at"),
                        "business_confirmed": bool(value.get("business_confirmed", False)),
                    }
        document_assistance = attributes.get("assisted_document_assistance")
        verification = attributes.get("organization_verification", {})
        verification_status = (
            str(verification.get("status", "not_started"))
            if isinstance(verification, dict) else "not_started"
        )
        saved_state = dict(organization.settings or {}).get("onboarding_state", {})
        current_step = str(
            saved_state.get("current_step")
            if isinstance(saved_state, dict) else "organization"
        )
        state = _onboarding_state(
            data,
            current_step,
            verification_status,
            last_saved_at=(
                saved_state.get("last_saved_at")
                if isinstance(saved_state, dict) else None
            ),
        )
        return jsonify({
            "case_id": case.id,
            "organization_id": organization.id,
            "applicant_name": display_name,
            "document_assistance_authorized": (
                isinstance(document_assistance, dict)
                and document_assistance.get("authorized") is True
            ),
            "document_assistance_updated_at": (
                document_assistance.get("updated_at")
                if isinstance(document_assistance, dict)
                and isinstance(document_assistance.get("updated_at"), str)
                else None
            ),
            "onboarding_data": safe_data,
            "field_provenance": safe_provenance,
            "current_step": state["current_step"],
            "completed_steps": state["completed_steps"],
            "step_statuses": state["step_statuses"],
            "completion_percentage": state["completion_percentage"],
            "last_saved_at": state["last_saved_at"],
        }), 200


@_idempotent_route("/auth/onboarding/progress", methods=["POST"])
@require_auth()
def save_onboarding_progress():
    def reject(code: str, message: str, field: str, status_code: int = 400):
        request_id = _request_id_value()
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id):
            request_id = "invalid"
        safe_field = field if re.fullmatch(r"[a-z_]{1,64}", field) else "onboarding"
        logger.info(
            "Onboarding progress rejected (request_id=%s, code=%s, field=%s).",
            request_id,
            code,
            safe_field,
        )
        return _api_error(code, message, status_code, {"field": safe_field})

    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return reject("invalid_onboarding_data", "Provide onboarding progress as a JSON object.", "onboarding")
    save_for_later = body.get("save_for_later", False)
    if not isinstance(save_for_later, bool):
        return reject("invalid_onboarding_data", "Save for Later must be a boolean value.", "save_for_later")
    assisted_case_id = body.get("assisted_case_id")
    if assisted_case_id is not None and (
        not isinstance(assisted_case_id, str)
        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", assisted_case_id)
    ):
        return reject("invalid_onboarding_data", "Choose a valid assisted onboarding case.", "assisted_case_id")
    current_step = body.get("current_step")
    if current_step == "security":
        current_step = "review"
    if current_step not in _ONBOARDING_STEPS:
        return reject("invalid_onboarding_step", "Choose a valid onboarding step.", "current_step")
    if assisted_case_id and (
        current_step not in _ONBOARDING_REPRESENTATIVE_STEP_FIELDS
        or save_for_later
    ):
        return reject(
            "assisted_representative_step_not_allowed",
            "Representatives may prepare organization, ownership, and non-secret onboarding details only.",
            "current_step",
            403,
        )
    submitted_data = body.get("data")
    issue = _validate_onboarding_data(submitted_data)
    if issue:
        return reject("invalid_onboarding_data", issue["message"], issue["field"])
    if assisted_case_id and set(submitted_data) - set().union(
        *_ONBOARDING_REPRESENTATIVE_STEP_FIELDS.values()
    ):
        return reject(
            "assisted_representative_step_not_allowed",
            "Representatives cannot enter applicant credentials, identity numbers, documents, or consent.",
            "onboarding",
            403,
        )

    saved_organization_id = ""
    reminder_payload: OnboardingSavedReminderEmail | None = None
    reminder_claim_id: str | None = None
    actor_user_id = user_id
    try:
        with SessionLocal() as session:
            if assisted_case_id:
                assigned = _assigned_assisted_case_for_representative(
                    session,
                    tenant_id=tenant_id,
                    user_id=actor_user_id,
                    case_id=assisted_case_id,
                    lock=True,
                )
                if assigned is None:
                    return _api_error("assisted_case_not_found", "The assigned onboarding case could not be found.", 404)
                _representative_account, _assisted_case, assisted_organization = assigned
                user_id = str(assisted_organization.owner_user_id or "").strip()
                if not user_id:
                    return _api_error("applicant_account_not_ready", "The applicant must activate and verify their account first.", 409)
            account = session.query(UserAccount).filter_by(
                id=user_id, tenant_id=tenant_id,
            ).with_for_update().first()
            if account is None:
                return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
            attributes = dict(account.attributes or {})
            if not attributes.get("email_verified", False):
                return _api_error("email_verification_required", "Verify your email before saving onboarding progress.", 403)
            if assisted_case_id and (
                str(attributes.get("onboarding_method") or "").upper() != "ASSISTED"
                or str(attributes.get("organization_id") or "") != assisted_organization.id
                or str(attributes.get("assisted_case_id") or "") != assisted_case_id
            ):
                return _api_error("applicant_account_not_ready", "The applicant account is not associated with this assisted case.", 409)
            correction_submission = None
            if attributes.get("onboarding_completed", False):
                organization_id = _onboarding_organization_id(session, user_id, tenant_id) or ""
                correction_submission = session.query(OnboardingSubmission).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).with_for_update().first() if organization_id else None
                correction_retry = (
                    correction_submission is not None
                    and correction_submission.status == "queue_failed"
                    and isinstance(correction_submission.metadata_json, dict)
                    and correction_submission.metadata_json.get("queue_failure_from_action_required") is True
                )
                if correction_submission is None or (
                    correction_submission.status != "needs_information" and not correction_retry
                ):
                    return _api_error("onboarding_already_completed", "Workspace setup is already complete.", 409)
            display_name = account.username
            identity = session.get(UserIdentity, account.id)
            if identity is not None:
                display_name = identity.display_name or " ".join(filter(None, (identity.first_name, identity.last_name))) or display_name
            merged = _default_onboarding_data(account, display_name)
            merged.update(_read_onboarding_draft(attributes))
            previous_data = dict(merged)
            step_data = {
                key: value
                for key, value in submitted_data.items()
                if key in _ONBOARDING_STEP_FIELDS[current_step]
            }
            merged.update(step_data)
            changed_fields = sorted(
                key for key, value in step_data.items()
                if previous_data.get(key) != value
            )
            issue = _validate_onboarding_data(merged)
            if issue:
                return reject("invalid_onboarding_data", issue["message"], issue["field"])
            organization, organization_issue = _ensure_onboarding_organization(
                session,
                account,
                attributes,
                merged,
            )
            if organization_issue == "invalid":
                return _api_error("onboarding_state_invalid", "The saved workspace could not be found.", 409)
            if organization_issue == "invalid_slug":
                return reject(
                    "invalid_onboarding_data",
                    "Use a valid workspace name with lowercase letters, numbers, and hyphens.",
                    "workspace_slug",
                )
            if organization_issue == "slug_taken":
                return _api_error("workspace_slug_unavailable", "This workspace identifier is already in use.", 409, {"field": "workspace_slug"})
            if organization_issue == "duplicate_registration":
                return _api_error(
                    "organization_already_registered",
                    "An organization with these registration details already has a workspace.",
                    409,
                    {"field": "registration_number"},
                )
            if organization is None:
                return _api_error("onboarding_workspace_unavailable", "Your workspace could not be saved. Try again.", 503)
            assisted_case_id = str(attributes.get("assisted_case_id") or "").strip()
            if assisted_case_id:
                assisted_case = session.query(AssistedOnboardingCase).filter_by(
                    id=assisted_case_id,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                ).first()
                if assisted_case is not None:
                    assisted_case.status = "in_progress"
                    assisted_case.updated_at = _now_utc()
            saved_organization_id = organization.id
            step_payloads = attributes.get("onboarding_step_payloads", {})
            if not isinstance(step_payloads, dict):
                step_payloads = {}
            step_payloads[current_step] = encrypt_value(step_data)
            attributes["onboarding_data"] = encrypt_value(merged)
            attributes["onboarding_step_payloads"] = step_payloads
            provenance = attributes.get("onboarding_field_provenance", {})
            if not isinstance(provenance, dict):
                provenance = {}
            entry_method = "representative" if assisted_case_id else "applicant"
            for field in changed_fields:
                provenance[field] = {
                    "actor_user_id": actor_user_id,
                    "entry_method": entry_method,
                    "entered_at": _now_utc().isoformat(),
                    "business_confirmed": False,
                }
            attributes["onboarding_field_provenance"] = provenance
            attributes["onboarding_current_step"] = current_step
            verification = attributes.get("organization_verification", {})
            verification_status = (
                str(verification.get("status", "not_started"))
                if isinstance(verification, dict) else "not_started"
            )
            saved_at = _now_utc().isoformat()
            state = _onboarding_state(
                merged,
                current_step,
                verification_status,
                last_saved_at=saved_at,
                activation_status=(
                    "PENDING_VERIFICATION"
                    if attributes.get("onboarding_completed", False)
                    else None
                ),
            )
            organization_settings = dict(organization.settings or {})
            organization_settings["default_currency"] = merged.get("default_currency", "KES")
            organization_settings["time_zone"] = merged.get("time_zone", "Africa/Nairobi")
            organization_settings["selected_source_ids"] = merged.get("selected_source_ids", [])
            organization_settings["selected_service_ids"] = merged.get("selected_service_ids", [])
            organization_settings["business_profile"] = {
                "industry": str(merged.get("industry") or "")[:100],
                "organization_type": str(merged.get("organization_type") or "")[:80],
                "use_cases": [
                    item for item in merged.get("use_cases", [])
                    if isinstance(item, str)
                ][:20],
            }
            organization_settings["onboarding_state"] = state
            organization.settings = organization_settings
            _onboarding_event(
                session,
                tenant_id=tenant_id,
                organization_id=organization.id,
                event_type="onboarding_step_saved",
                idempotency_key=f"onboarding-step:{organization.id}:{current_step}:{_request_id_value()}",
                actor_user_id=actor_user_id,
                to_status=current_step,
                visibility="internal",
                details={
                    "step": current_step,
                    "changed_fields": changed_fields,
                    "entry_method": entry_method,
                    **({"assisted_case_id": assisted_case_id} if assisted_case_id else {}),
                },
            )
            if save_for_later:
                recipient = str(account.email or "").strip().lower()
                reminder_state = attributes.get("onboarding_saved_reminder")
                if not isinstance(reminder_state, dict):
                    reminder_state = {}
                now = _now_utc()

                def is_recent(value: object, window: timedelta) -> bool:
                    if not isinstance(value, str):
                        return False
                    try:
                        timestamp = datetime.fromisoformat(value)
                        if timestamp.tzinfo is None:
                            timestamp = timestamp.replace(tzinfo=now.tzinfo)
                        return now - timestamp < window
                    except ValueError:
                        return False

                sending_recently = (
                    reminder_state.get("status") == "sending"
                    and is_recent(reminder_state.get("claimed_at"), timedelta(minutes=5))
                )
                attempted_recently = is_recent(reminder_state.get("last_attempt_at"), timedelta(hours=24))
                if recipient and not sending_recently and not attempted_recently:
                    reminder_claim_id = uuid.uuid4().hex
                    reminder_event_id = uuid.uuid4().hex
                    reminder_state.update({
                        "status": "sending",
                        "claim_id": reminder_claim_id,
                        "event_id": reminder_event_id,
                        "claimed_at": now.isoformat(),
                        "last_attempt_at": now.isoformat(),
                    })
                    attributes["onboarding_saved_reminder"] = reminder_state
                    reminder_payload = {
                        "template": "onboarding_saved_reminder",
                        "to": recipient,
                        "user_id": user_id,
                        "event_id": reminder_event_id,
                        "workspace_name": organization.name,
                        "dashboard_url": app_url("/onboarding"),
                    }
            account.attributes = attributes
            session.commit()
        if reminder_payload is not None and reminder_claim_id is not None:
            result = dispatch_email_template(reminder_payload)
            with SessionLocal() as session:
                with session.begin():
                    account = session.query(UserAccount).filter_by(
                        id=user_id,
                        tenant_id=tenant_id,
                    ).with_for_update().first()
                    if account is not None:
                        attributes = dict(account.attributes or {})
                        current = attributes.get("onboarding_saved_reminder")
                        if isinstance(current, dict) and current.get("claim_id") == reminder_claim_id:
                            current.update({
                                "status": "accepted" if result.ok else "failed",
                                "updated_at": _now_utc().isoformat(),
                                "error_code": None if result.ok else (result.error_code or "EMAIL_DELIVERY_FAILED"),
                            })
                            attributes["onboarding_saved_reminder"] = current
                            account.attributes = attributes
            if not result.ok:
                logger.warning(
                    "Onboarding reminder email was not accepted (user_id=%s, error_code=%s).",
                    user_id,
                    result.error_code or "EMAIL_DELIVERY_FAILED",
                )
        return jsonify({
            "onboarding_required": not bool(attributes.get("onboarding_completed", False)),
            "current_step": current_step,
            "data": merged,
            "organization_id": saved_organization_id,
            "completed_steps": state["completed_steps"],
            "step_statuses": state["step_statuses"],
            "completion_percentage": state["completion_percentage"],
            "last_saved_at": state["last_saved_at"],
            "activation_status": state["activation_status"],
        }), 200
    except SQLAlchemyError:
        logger.exception("Onboarding progress persistence failed (user_id=%s).", user_id)
        return _api_error("onboarding_save_failed", "Your progress could not be saved. Try again.", 503)


def _onboarding_admin_organization(session, user_id: str, tenant_id: str) -> Optional[Organization]:
    organization_id = _onboarding_organization_id(session, user_id, tenant_id)
    if organization_id is None:
        return None
    organization = session.query(Organization).filter_by(
        id=organization_id,
        tenant_id=tenant_id,
        owner_user_id=user_id,
    ).first()
    if organization is not None:
        return organization
    membership = session.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.tenant_id == tenant_id,
        OrganizationMembership.user_id == user_id,
        OrganizationMembership.active.is_(True),
        OrganizationMembership.role == "owner",
    ).first()
    return session.query(Organization).filter_by(
        id=organization_id,
        tenant_id=tenant_id,
    ).first() if membership else None


def _add_onboarding_audit(
    session,
    tenant_id: str,
    user_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Dict[str, Any],
    idempotency_key: str,
    outcome: str = "success",
) -> None:
    audit_details = dict(details)
    audit_details.setdefault("reason", f"Onboarding action completed: {action}.")
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=tenant_id,
            actor=user_id,
            actor_id=user_id,
            actor_type="user",
            action=action,
            category="configuration",
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            details=audit_details,
            idempotency_key=idempotency_key,
        ),
    )


@_idempotent_route("/auth/onboarding/team", methods=["GET"])
@require_auth()
def list_onboarding_team():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        organization = _onboarding_admin_organization(session, user_id, tenant_id)
        if organization is None:
            return _api_error("onboarding_workspace_unavailable", "Save your organization profile before managing workspace access.", 409)
        members = session.query(OrganizationMembership, UserAccount).join(
            UserAccount,
            (UserAccount.id == OrganizationMembership.user_id)
            & (UserAccount.tenant_id == OrganizationMembership.tenant_id),
        ).filter(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.tenant_id == tenant_id,
            OrganizationMembership.active.is_(True),
        ).order_by(OrganizationMembership.created_at.asc()).all()
        invitations = session.query(OrganizationInvitation).filter_by(
            organization_id=organization.id,
            tenant_id=tenant_id,
            status="pending",
            invitation_type="team",
        ).order_by(OrganizationInvitation.created_at.asc()).all()
        access_request_query = session.query(AssistedOnboardingRequest).filter_by(
            requested_organization_id=organization.id,
            request_type="membership_access",
        )
        access_request_total = access_request_query.count()
        access_requests = access_request_query.order_by(
            AssistedOnboardingRequest.created_at.desc(),
        ).limit(100).all()
        access_request_ids = [item.id for item in access_requests]
        access_events = session.query(AssistedOnboardingRequestEvent).filter(
            AssistedOnboardingRequestEvent.request_id.in_(access_request_ids or ["__none__"]),
        ).order_by(AssistedOnboardingRequestEvent.created_at.asc()).all()
        events_by_request = {}
        for event in access_events:
            events_by_request.setdefault(event.request_id, []).append({
                "event_type": event.event_type,
                "from_status": event.from_status,
                "to_status": event.to_status,
                "actor_user_id": event.actor_user_id,
                "created_at": event.created_at.isoformat(),
            })
        linked_invitations = session.query(OrganizationInvitation).filter(
            OrganizationInvitation.source_access_request_id.in_(access_request_ids or ["__none__"]),
            OrganizationInvitation.tenant_id == tenant_id,
            OrganizationInvitation.organization_id == organization.id,
        ).order_by(OrganizationInvitation.created_at.asc()).all()
        invitations_by_request = {}
        for invitation in linked_invitations:
            invitations_by_request.setdefault(invitation.source_access_request_id, []).append({
                "id": invitation.id,
                "email": invitation.email,
                "role": invitation.role,
                "status": invitation.status,
                "email_status": invitation.provider_status,
                "created_at": invitation.created_at.isoformat(),
                "expires_at": invitation.expires_at.isoformat(),
                "accepted_at": invitation.accepted_at.isoformat() if invitation.accepted_at else None,
                "revoked_at": invitation.revoked_at.isoformat() if invitation.revoked_at else None,
            })
        serialized_access_requests = []
        for item in access_requests:
            try:
                details = json.loads(decrypt_value(item.encrypted_details))
            except (ValueError, TypeError, json.JSONDecodeError):
                logger.error(
                    "Access request details could not be decrypted (request_id=%s).",
                    item.id,
                )
                return _api_error(
                    "access_request_unavailable",
                    "Some access request details could not be loaded.",
                    503,
                )
            details = details if isinstance(details, dict) else {}
            membership = session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                organization_id=organization.id,
                user_id=item.requester_user_id,
                active=True,
            ).one_or_none() if item.requester_user_id else None
            serialized_access_requests.append({
                "id": item.id,
                "reference": item.reference_number,
                "name": item.full_name,
                "email": item.work_email,
                "phone": details.get("phone", ""),
                "job_title": details.get("job_title", ""),
                "department": details.get("department", ""),
                "preferred_contact_method": details.get("preferred_contact_method", ""),
                "reason": details.get("description", ""),
                "requested_role": item.requested_role,
                "status": item.status,
                "submitted_at": item.created_at.isoformat(),
                "updated_at": item.updated_at.isoformat(),
                "resubmission_allowed": item.resubmission_allowed,
                "customer_visible_update": item.customer_visible_update,
                "timeline": events_by_request.get(item.id, []),
                "invitations": invitations_by_request.get(item.id, []),
                "membership": ({
                    "id": membership.id,
                    "role": membership.role,
                    "created_at": membership.created_at.isoformat(),
                } if membership is not None else None),
            })
        return jsonify({
            "members": [{
                "id": membership.id,
                "email": account.email or "",
                "name": account.username or "",
                "role": membership.role,
            } for membership, account in members],
            "invitations": [{
                "id": invitation.id,
                "email": invitation.email,
                "invitee_name": invitation.invitee_name or "",
                "role": invitation.role,
                "status": invitation.status,
                "email_status": invitation.provider_status,
                "expires_at": invitation.expires_at.isoformat(),
            } for invitation in invitations],
            "access_requests": serialized_access_requests,
            "access_requests_total": access_request_total,
        }), 200


@_idempotent_route(
    "/auth/onboarding/team/access-requests/<request_id>/decision",
    methods=["POST"],
)
@rate_limit(max_requests_per_minute=20, endpoint_name="organization_access_request_decision")
@require_auth()
def decide_onboarding_access_request(request_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _api_error("invalid_access_request_action", "Choose an action and provide the required details.", 400)
    decision = str(body.get("decision") or "").strip().lower()
    if decision not in {"approve", "reject", "request_information"}:
        return _api_error("invalid_access_request_action", "Choose approve, reject, or request_information.", 400)
    reason_value = body.get("reason", "")
    reason = " ".join(reason_value.split()) if isinstance(reason_value, str) else ""
    if decision in {"reject", "request_information"} and not reason:
        return _api_error("access_request_reason_required", "Provide a reason or the information requested.", 400)
    if len(reason) > 1000:
        return _api_error("access_request_reason_too_long", "Use 1,000 characters or fewer.", 400)
    resubmission_allowed = body.get("resubmission_allowed", False)
    if decision == "reject" and not isinstance(resubmission_allowed, bool):
        return _api_error("invalid_resubmission_policy", "Choose whether another request may be submitted.", 400)

    invitation_token = None
    invitation_id = None
    organization_id = None
    workspace_name = ""
    response_payload = None
    try:
        with SessionLocal() as session:
            organization = _onboarding_admin_organization(session, user_id, tenant_id)
            if organization is None:
                return _api_error("onboarding_workspace_unavailable", "Workspace access could not be updated.", 403)
            organization_id = organization.id
            workspace_name = organization.name
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id,
                requested_organization_id=organization.id,
                request_type="membership_access",
            ).with_for_update().one_or_none()
            if item is None:
                return _api_error("access_request_not_found", "The access request could not be found.", 404)

            if decision == "approve" and item.status == "APPROVED":
                existing_invitation = session.query(OrganizationInvitation).filter_by(
                    source_access_request_id=item.id,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    status="pending",
                ).filter(
                    OrganizationInvitation.expires_at > _now_utc(),
                ).order_by(OrganizationInvitation.created_at.desc()).first()
                if existing_invitation is not None:
                    return jsonify({
                        "status": item.status,
                        "invitation": {
                            "id": existing_invitation.id,
                            "email": existing_invitation.email,
                            "role": existing_invitation.role,
                            "status": existing_invitation.status,
                            "email_status": existing_invitation.provider_status,
                            "expires_at": existing_invitation.expires_at.isoformat(),
                        },
                        "idempotent_replay": True,
                    }), 200
            if decision == "reject" and item.status == "REJECTED":
                if (
                    item.customer_visible_update == reason
                    and item.resubmission_allowed is resubmission_allowed
                ):
                    return jsonify({"status": item.status, "idempotent_replay": True}), 200
            if decision == "request_information" and item.status == "ON_HOLD":
                if item.customer_visible_update == reason:
                    return jsonify({"status": item.status, "idempotent_replay": True}), 200
            if item.status not in {
                "RECEIVED",
                "CONTACT_PENDING",
                "CONTACTED",
                "IN_PROGRESS",
                "ON_HOLD",
                "APPROVED",
            }:
                return _api_error("invalid_access_request_transition", "This request can no longer be changed.", 409)

            previous_status = item.status
            now = _now_utc()
            event_key = (
                f"organization-admin:{decision}:"
                f"{hashlib.sha256(reason.encode('utf-8')).hexdigest()[:16]}:"
                f"{int(resubmission_allowed)}"
            )
            if decision == "approve":
                if str(organization.status or "").strip().lower() != "active":
                    return _api_error("organization_unavailable", "This workspace cannot accept new members.", 409)
                normalized_email = _normalize_registration_email(item.work_email)
                account = session.query(UserAccount).filter(
                    UserAccount.tenant_id == tenant_id,
                    or_(
                        func.lower(func.trim(UserAccount.email)) == normalized_email,
                        func.lower(func.trim(UserAccount.canonical_email)) == normalized_email,
                    ),
                ).with_for_update().one_or_none()
                if account is not None:
                    if account.status != "active":
                        return _api_error("account_unavailable", "This applicant's account cannot accept workspace access.", 409)
                    attributes = account.attributes if isinstance(account.attributes, dict) else {}
                    if attributes.get("email_verified") is not True:
                        return _api_error("email_verification_required", "The applicant must verify their email before approval.", 409)
                    linked_organization_id = str(attributes.get("organization_id") or "").strip()
                    if linked_organization_id and linked_organization_id != organization.id:
                        return _api_error("account_workspace_conflict", "This applicant's account needs support review before it can join another workspace.", 409)
                    existing_membership = session.query(OrganizationMembership).filter_by(
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        user_id=account.id,
                        active=True,
                    ).with_for_update().first()
                    if existing_membership is not None:
                        item.status = "FULFILLED"
                        item.customer_visible_update = "Your account already has access to this workspace."
                        item.updated_at = now
                        session.add(AssistedOnboardingRequestEvent(
                            id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                            request_id=item.id,
                            event_type="request_fulfilled",
                            from_status=previous_status,
                            to_status="FULFILLED",
                            actor_user_id=user_id,
                            details={
                                "reason": "membership_already_exists",
                                "membership_id": existing_membership.id,
                                "membership_role": existing_membership.role,
                            },
                            idempotency_key=f"{event_key}:already-member",
                            created_at=now,
                        ))
                        _add_onboarding_audit(
                            session,
                            tenant_id,
                            user_id,
                            "organization.access_request.fulfilled",
                            "assisted_onboarding_request",
                            item.id,
                            {"previous_status": previous_status, "membership_id": existing_membership.id},
                            f"organization.access_request:{item.id}:{event_key}",
                        )
                        session.commit()
                        return jsonify({"status": "FULFILLED", "membership_exists": True}), 200

                pending_invitation = session.query(OrganizationInvitation).filter(
                    OrganizationInvitation.tenant_id == tenant_id,
                    OrganizationInvitation.organization_id == organization.id,
                    func.lower(func.trim(OrganizationInvitation.email)) == normalized_email,
                    OrganizationInvitation.invitation_type == "team",
                    OrganizationInvitation.status == "pending",
                ).with_for_update().first()
                if pending_invitation is not None:
                    invitation_expiry = pending_invitation.expires_at
                    if invitation_expiry.tzinfo is None:
                        invitation_expiry = invitation_expiry.replace(tzinfo=timezone.utc)
                    if invitation_expiry <= now:
                        pending_invitation.status = "expired"
                        pending_invitation = None
                if pending_invitation is not None:
                    if pending_invitation.role != item.requested_role:
                        return _api_error("invitation_role_conflict", "A different-role invitation is already pending for this applicant.", 409)
                    pending_invitation.source_access_request_id = item.id
                    item.status = "APPROVED"
                    item.customer_visible_update = "Your request was approved. Accept the existing invitation sent to your email."
                    item.updated_at = now
                    invitation_id = pending_invitation.id
                else:
                    pending_count = session.query(OrganizationInvitation.id).filter_by(
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        invitation_type="team",
                        status="pending",
                    ).count()
                    if pending_count >= 15:
                        return _api_error("invitation_limit_reached", "This workspace has reached its pending invitation limit.", 409)
                    invitation_id = f"invite_{uuid.uuid4().hex[:16]}"
                    invitation_token = secrets.token_urlsafe(32)
                    invitation = OrganizationInvitation(
                        id=invitation_id,
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        email=normalized_email,
                        role=item.requested_role,
                        invitee_name=item.full_name,
                        invitation_type="team",
                        purpose="TEAM_MEMBER",
                        source_access_request_id=item.id,
                        token_digest=hashlib.sha256(invitation_token.encode("utf-8")).hexdigest(),
                        status="pending",
                        provider_status="unknown",
                        invited_by_user_id=user_id,
                        created_at=now,
                        expires_at=now + timedelta(days=7),
                    )
                    session.add(invitation)
                    from pesaguard.workers.notifications.delivery_capabilities import (
                        create_invitation_issuance_capability,
                    )

                    create_invitation_issuance_capability(session, invitation, invitation_token)
                    item.status = "APPROVED"
                    item.customer_visible_update = "Your request was approved. A secure workspace invitation has been sent to your email."
                    item.updated_at = now
                item.resubmission_allowed = False
                response_payload = {
                    "status": item.status,
                    "invitation": {
                        "id": invitation_id,
                        "email": item.work_email,
                        "role": item.requested_role,
                        "status": "pending",
                        "email_status": "unknown" if invitation_token else pending_invitation.provider_status,
                        "expires_at": (
                            (now + timedelta(days=7)).isoformat()
                            if invitation_token else pending_invitation.expires_at.isoformat()
                        ),
                    },
                }
            else:
                item.status = "REJECTED" if decision == "reject" else "ON_HOLD"
                item.customer_visible_update = reason
                item.resubmission_allowed = resubmission_allowed if decision == "reject" else False
                item.updated_at = now

            if decision == "approve":
                event_key = f"organization-admin:approve:{invitation_id}"
            session.add(AssistedOnboardingRequestEvent(
                id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                request_id=item.id,
                event_type={
                    "approve": "organization_request_approved",
                    "reject": "organization_request_rejected",
                    "request_information": "organization_request_information_requested",
                }[decision],
                from_status=previous_status,
                to_status=item.status,
                actor_user_id=user_id,
                details={
                    "reason": reason or None,
                    "resubmission_allowed": item.resubmission_allowed,
                    "invitation_id": invitation_id,
                    "requested_role": item.requested_role,
                },
                idempotency_key=event_key,
                created_at=now,
            ))
            _add_onboarding_audit(
                session,
                tenant_id,
                user_id,
                f"organization.access_request.{decision}",
                "assisted_onboarding_request",
                item.id,
                {
                    "previous_status": previous_status,
                    "new_status": item.status,
                    "reason": reason or None,
                    "resubmission_allowed": item.resubmission_allowed,
                    "invitation_id": invitation_id,
                },
                f"organization.access_request:{item.id}:{event_key}",
            )
            from pesaguard.modules.onboarding.assisted_intake import (
                queue_membership_access_status_email,
            )

            queue_membership_access_status_email(session, item, update_id=event_key)
            session.commit()
    except (IntegrityError, SQLAlchemyError, ValueError):
        logger.exception(
            "Organization access request decision failed (request_id=%s actor_id=%s).",
            request_id,
            user_id,
        )
        return _api_error("access_request_update_failed", "The access request could not be updated. Try again.", 503)

    if invitation_token and invitation_id and response_payload:
        invite_url = app_url("/accept-invite", query={"token": invitation_token})
        invite_result = send_team_invite_email(
            to=response_payload["invitation"]["email"],
            invitation_id=invitation_id,
            organization_id=organization_id,
            workspace_name=workspace_name,
            invited_by="Your workspace administrator",
            role=response_payload["invitation"]["role"],
            invite_url=invite_url,
            expires_in_days=7,
            invitee_name=None,
        )
        with SessionLocal() as session:
            with session.begin():
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=invitation_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    source_access_request_id=request_id,
                ).with_for_update().one_or_none()
                if invitation is not None:
                    invitation.provider_status = "accepted" if invite_result.ok else "failed"
                    if not invite_result.ok:
                        invitation.status = "revoked"
                        invitation.revoked_at = _now_utc()
                    _add_onboarding_audit(
                        session,
                        tenant_id,
                        user_id,
                        "organization.access_request.invitation_email_requested",
                        "organization_invitation",
                        invitation_id,
                        {"provider_status": invitation.provider_status},
                        f"organization.access_request.invitation_email:{invitation_id}",
                        outcome="success" if invite_result.ok else "failure",
                    )
        if not invite_result.ok:
            logger.warning(
                "Access request invitation email provider did not accept the request (invitation_id=%s error_code=%s).",
                invitation_id,
                invite_result.error_code or "EMAIL_UNAVAILABLE",
            )
            return _api_error("invitation_email_unavailable", "The invitation could not be emailed. The administrator can retry approval.", 503)
        response_payload["invitation"]["email_status"] = "accepted"
    return jsonify(response_payload or {"status": "updated"}), 200


@_idempotent_route("/auth/team/directory", methods=["GET"])
@require_auth("read:team_directory")
def list_organization_team_directory():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
        organization_id = str(attributes.get("organization_id") or "").strip()
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none() if organization_id else None
        caller_membership = session.query(OrganizationMembership.id).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).first() if organization is not None else None
        if organization is None or caller_membership is None:
            return _api_error(
                "organization_access_required",
                "An active organization membership is required to view the team directory.",
                403,
            )
        members = session.query(OrganizationMembership, UserAccount).join(
            UserAccount,
            (UserAccount.id == OrganizationMembership.user_id)
            & (UserAccount.tenant_id == OrganizationMembership.tenant_id),
        ).filter(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.tenant_id == tenant_id,
            OrganizationMembership.active.is_(True),
            UserAccount.status == "active",
        ).order_by(OrganizationMembership.created_at.asc(), OrganizationMembership.id.asc()).all()
        items = [{
            "id": membership.id,
            "name": account.username,
            "role": membership.role,
            "joined_at": membership.created_at.isoformat() if membership.created_at else None,
        } for membership, account in members]
        return jsonify({"items": items, "total": len(items)}), 200


@_idempotent_route("/auth/organization/documents", methods=["GET"])
@require_auth("read:organization_documents")
def list_organization_document_records():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    try:
        page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
        per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
    except ValueError:
        return _api_error("invalid_pagination", "page and per_page must be integers.", 400)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
        organization_id = str(attributes.get("organization_id") or "").strip()
        organization = session.query(Organization.id).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none() if organization_id else None
        membership = session.query(OrganizationMembership.id).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).first() if organization is not None else None
        if organization is None or membership is None:
            return _api_error(
                "organization_access_required",
                "An active organization membership is required to view document records.",
                403,
            )

        query = session.query(OnboardingEvidenceDocument).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
        )
        total = query.count()
        documents = query.order_by(
            OnboardingEvidenceDocument.uploaded_at.desc(),
            OnboardingEvidenceDocument.id.asc(),
        ).offset((page - 1) * per_page).limit(per_page).all()
        return jsonify({
            "items": [{
                "id": document.id,
                "document_type": document.document_type,
                "version": document.version,
                "is_current": document.is_current,
                "verification_status": document.verification_status,
                "storage_status": document.storage_status,
                "size_bytes": document.size_bytes,
                "uploaded_at": document.uploaded_at.isoformat(),
                "expires_at": document.expires_at.isoformat() if document.expires_at else None,
            } for document in documents],
            "total": total,
            "page": page,
            "per_page": per_page,
        }), 200


@_idempotent_route("/auth/onboarding/team/invitations", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="onboarding_team_invite")
@require_auth()
def create_onboarding_team_invitation():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _api_error("invalid_invitation", "Enter an email address and access role.", 400)
    email = _normalize_registration_email(body.get("email"))
    role = body.get("role")
    if not email or role not in {"analyst", "auditor"}:
        return _api_error("invalid_invitation", "Enter a valid email address and choose a supported access role.", 400)
    invitee_name_value = body.get("invitee_name", "")
    if not isinstance(invitee_name_value, str) or not invitee_name_value.strip():
        return _api_error("invalid_invitee_name", "Enter the invited member's full name.", 400)
    invitee_name = " ".join(invitee_name_value.split())
    if len(invitee_name) > 160:
        return _api_error("invalid_invitee_name", "The invited member's name must be 160 characters or fewer.", 400)

    invitation_id = f"invite_{uuid.uuid4().hex[:16]}"
    invitation_token = secrets.token_urlsafe(32)
    token_digest = hashlib.sha256(invitation_token.encode("utf-8")).hexdigest()
    organization_id = ""
    workspace_name = ""
    inviter_name = ""
    try:
        with SessionLocal() as session:
            organization = _onboarding_admin_organization(session, user_id, tenant_id)
            if organization is None:
                return _api_error("onboarding_workspace_unavailable", "Save your organization profile before inviting team members.", 409)
            organization_id = organization.id
            session.query(Organization.id).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).first()
            if account is None:
                return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
            if _normalize_registration_email(account.email) == email:
                return _api_error("invitation_self_not_allowed", "You already have owner access to this workspace.", 409)
            existing_account = session.query(UserAccount).filter_by(
                email=email,
                tenant_id=tenant_id,
            ).first()
            if existing_account is not None and existing_account.status != "active":
                return _api_error(
                    "invitee_account_unavailable",
                    "This account cannot accept workspace invitations.",
                    409,
                )
            if existing_account is not None and session.query(OrganizationMembership.id).filter_by(
                organization_id=organization_id,
                tenant_id=tenant_id,
                user_id=existing_account.id,
                active=True,
            ).first() is not None:
                return _api_error("team_member_exists", "This person already has access to the workspace.", 409)
            pending_invitation = session.query(OrganizationInvitation).filter_by(
                organization_id=organization_id,
                tenant_id=tenant_id,
                email=email,
                status="pending",
            ).with_for_update().first()
            if pending_invitation is not None:
                return _api_error("invitation_already_pending", "An invitation is already pending for this email address.", 409)
            pending_team_invitation_count = session.query(OrganizationInvitation.id).filter_by(
                organization_id=organization_id,
                tenant_id=tenant_id,
                invitation_type="team",
                status="pending",
            ).count()
            if pending_team_invitation_count >= 15:
                return _api_error("invitation_limit_reached", "A workspace can have up to 15 pending team invitations.", 409)
            workspace_name = organization.name
            identity = session.get(UserIdentity, user_id)
            inviter_name = (
                identity.display_name if identity else None
            ) or account.username or "Your workspace administrator"
            invitation = OrganizationInvitation(
                id=invitation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                email=email,
                role=role,
                invitee_name=invitee_name or None,
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=token_digest,
                status="pending",
                provider_status="unknown",
                invited_by_user_id=user_id,
                created_at=_now_utc(),
                expires_at=_now_utc() + timedelta(days=7),
            )
            session.add(invitation)
            from pesaguard.workers.notifications.delivery_capabilities import (
                create_invitation_issuance_capability,
            )

            create_invitation_issuance_capability(
                session,
                invitation,
                invitation_token,
            )
            _add_onboarding_audit(
                session,
                tenant_id,
                user_id,
                "onboarding.team_invitation_created",
                "organization_invitation",
                invitation_id,
                {"role": role, "email_hash": _password_reset_token_hash(email)},
                f"onboarding.invitation.create:{invitation_id}",
            )
            session.commit()
    except SQLAlchemyError:
        logger.exception("Onboarding team invitation could not be saved (user_id=%s).", user_id)
        return _api_error("invitation_save_failed", "The invitation could not be created. Try again.", 503)

    invite_url = app_url("/accept-invite", query={"token": invitation_token})
    result = send_team_invite_email(
        to=email,
        invitation_id=invitation_id,
        organization_id=organization_id,
        workspace_name=workspace_name,
        invited_by=inviter_name,
        role=role,
        invite_url=invite_url,
        expires_in_days=7,
        invitee_name=invitee_name or None,
    )
    with SessionLocal() as session:
        with session.begin():
            invitation = session.query(OrganizationInvitation).filter_by(
                id=invitation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().first()
            if invitation is not None:
                invitation.provider_status = "accepted" if result.ok else "failed"
                if not result.ok:
                    invitation.status = "revoked"
                _add_onboarding_audit(
                    session,
                    tenant_id,
                    user_id,
                    "onboarding.team_invitation_email_requested",
                    "organization_invitation",
                    invitation_id,
                    {"provider_status": invitation.provider_status},
                    f"onboarding.invitation.email:{invitation_id}",
                    outcome="success" if result.ok else "failure",
                )
    if not result.ok:
        logger.warning(
            "Team invitation email provider did not accept the request (invitation_id=%s, error_code=%s).",
            invitation_id,
            result.error_code or "EMAIL_UNAVAILABLE",
        )
        return _api_error("invitation_email_unavailable", "The invitation email could not be sent. Please try again.", 503)
    return jsonify({
        "invitation": {
            "id": invitation_id,
            "email": email,
            "invitee_name": invitee_name,
            "role": role,
            "status": "pending",
            "email_status": "accepted",
            "expires_at": (_now_utc() + timedelta(days=7)).isoformat(),
        },
        "message": "The email provider accepted the invitation request; this does not confirm delivery.",
    }), 201


@_idempotent_route("/auth/onboarding/team/members/<member_id>", methods=["PATCH"])
@require_auth()
def update_onboarding_team_member(member_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    body = request.get_json(silent=True)
    role = body.get("role") if isinstance(body, dict) else None
    if role not in {"analyst", "auditor"}:
        return _api_error("invalid_team_role", "Choose a supported workspace access role.", 400)
    access_update: AccessUpdatedEmail | None = None
    try:
        with SessionLocal() as session:
            organization = _onboarding_admin_organization(session, user_id, tenant_id)
            if organization is None:
                return _api_error("onboarding_workspace_unavailable", "Workspace access could not be updated.", 404)
            membership = session.query(OrganizationMembership).filter_by(
                id=member_id,
                organization_id=organization.id,
                tenant_id=tenant_id,
                active=True,
            ).with_for_update().first()
            if membership is None:
                return _api_error("team_member_not_found", "The workspace member could not be found.", 404)
            if membership.role == "owner":
                return _api_error("team_owner_role_protected", "Workspace owner access cannot be changed here.", 409)
            previous_role = membership.role
            member_user_id = membership.user_id
            member_account = session.query(UserAccount).filter_by(
                id=member_user_id,
                tenant_id=tenant_id,
            ).first()
            member_attributes = dict(member_account.attributes or {}) if member_account else {}
            membership.role = role
            if previous_role != role:
                bind_organization_role(
                    session,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    user_id=member_user_id,
                    role_name=role,
                    granted_by=user_id,
                )
            _add_onboarding_audit(
                session,
                tenant_id,
                user_id,
                "onboarding.team_member_role_changed",
                "organization_membership",
                member_id,
                {"previous_role": previous_role, "new_role": role},
                f"onboarding.member.role:{member_id}:{uuid.uuid4().hex}",
            )
            session.commit()
            if previous_role != role:
                _revoke_user_sessions(
                    member_user_id,
                    tenant_id,
                    "organization membership role changed",
                )
            member_email = str(member_account.email or "").strip().lower() if member_account else ""
            if (
                previous_role != role
                and member_email
                and member_attributes.get("email_verified", False)
            ):
                access_update = {
                    "template": "access_updated",
                    "to": member_email,
                    "organization_id": organization.id,
                    "event_id": uuid.uuid4().hex,
                    "user_id": member_user_id,
                    "workspace_name": organization.name,
                    "change": "role_changed",
                    "previous_role": previous_role,
                    "new_role": role,
                }
    except SQLAlchemyError:
        logger.exception("Onboarding team role update failed (member_id=%s).", member_id)
        return _api_error("team_member_update_failed", "The workspace access role could not be updated. Try again.", 503)
    if access_update is not None:
        result = dispatch_email_template(access_update)
        if not result.ok:
            logger.warning(
                "Workspace access update email was not accepted (user_id=%s, error_code=%s).",
                access_update["user_id"],
                result.error_code or "EMAIL_DELIVERY_FAILED",
            )
    return jsonify({"member": {"id": member_id, "role": role}}), 200


@_idempotent_route("/auth/onboarding/team/members/<member_id>", methods=["DELETE"])
@require_auth()
def revoke_onboarding_team_member(member_id: str):
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    access_update: AccessUpdatedEmail | None = None
    try:
        with SessionLocal() as session:
            organization = _onboarding_admin_organization(session, user_id, tenant_id)
            if organization is None:
                return _api_error("onboarding_workspace_unavailable", "Workspace access could not be updated.", 404)
            membership = session.query(OrganizationMembership).filter_by(
                id=member_id,
                organization_id=organization.id,
                tenant_id=tenant_id,
                active=True,
            ).with_for_update().first()
            if membership is None:
                return _api_error("team_member_not_found", "The workspace member could not be found.", 404)
            if membership.role == "owner":
                return _api_error("team_owner_role_protected", "Workspace owner access cannot be removed here.", 409)
            member_user_id = membership.user_id
            previous_role = membership.role
            member_account = session.query(UserAccount).filter_by(
                id=member_user_id,
                tenant_id=tenant_id,
            ).first()
            member_attributes = dict(member_account.attributes or {}) if member_account else {}
            membership.active = False
            session.query(IAMRoleBinding).filter_by(
                tenant_id=tenant_id,
                subject_type="user",
                subject_id=member_user_id,
                scope_type="organization",
                scope_id=organization.id,
                status="active",
            ).update(
                {IAMRoleBinding.status: "revoked"},
                synchronize_session=False,
            )
            _add_onboarding_audit(
                session,
                tenant_id,
                user_id,
                "onboarding.team_member_access_revoked",
                "organization_membership",
                member_id,
                {"previous_role": previous_role, "new_role": None},
                f"onboarding.member.revoke:{member_id}:{uuid.uuid4().hex}",
            )
            session.commit()
            _revoke_user_sessions(
                member_user_id,
                tenant_id,
                "organization membership revoked",
            )
            member_email = str(member_account.email or "").strip().lower() if member_account else ""
            if member_email and member_attributes.get("email_verified", False):
                access_update = {
                    "template": "access_updated",
                    "to": member_email,
                    "organization_id": organization.id,
                    "event_id": uuid.uuid4().hex,
                    "user_id": member_user_id,
                    "workspace_name": organization.name,
                    "change": "access_revoked",
                    "previous_role": previous_role,
                    "new_role": None,
                }
    except SQLAlchemyError:
        logger.exception("Onboarding team access revocation failed (member_id=%s).", member_id)
        return _api_error("team_member_revoke_failed", "The workspace access could not be removed. Try again.", 503)
    if access_update is not None:
        result = dispatch_email_template(access_update)
        if not result.ok:
            logger.warning(
                "Workspace access removal email was not accepted (user_id=%s, error_code=%s).",
                access_update["user_id"],
                result.error_code or "EMAIL_DELIVERY_FAILED",
            )
    return jsonify({"member": {"id": member_id, "status": "revoked"}}), 200


@_idempotent_route("/auth/invitations/accept", methods=["POST"])
@require_auth()
def accept_organization_invitation():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    body = request.get_json(silent=True)
    token = str(body.get("token") or "").strip() if isinstance(body, dict) else ""
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        return _api_error("invalid_invitation", "This invitation is invalid or expired. Ask the workspace owner for a new one.", 400)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            if account is None:
                return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
            if account.status != "active":
                return _api_error(
                    "account_unavailable",
                    "Your account cannot accept workspace invitations.",
                    403,
                )
            attributes = dict(account.attributes or {})
            if not attributes.get("email_verified", False):
                return _api_error("email_verification_required", "Verify your email before accepting a workspace invitation.", 403)
            invitation = session.query(OrganizationInvitation).filter_by(
                token_digest=digest,
                tenant_id=tenant_id,
            ).with_for_update().first()
            if invitation is None or not hmac.compare_digest(invitation.token_digest, digest):
                return _api_error("invalid_invitation", "This invitation is invalid or expired. Ask the workspace owner for a new one.", 404)
            normalized_email = _normalize_registration_email(account.email)
            if not normalized_email or not hmac.compare_digest(invitation.email, normalized_email):
                return _api_error("invitation_email_mismatch", "Sign in with the email address that received this invitation.", 403)
            expires_at = invitation.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if invitation.status != "pending" or expires_at <= _now_utc():
                if invitation.status == "pending":
                    invitation.status = "expired"
                    from pesaguard.modules.notifications.reminder_lifecycle import (
                        cancel_secure_reminders_for_invitation,
                    )

                    cancel_secure_reminders_for_invitation(session, invitation.id)
                    expired_at = _now_utc()
                    organization = session.query(Organization).filter_by(
                        id=invitation.organization_id,
                        tenant_id=tenant_id,
                    ).one_or_none()
                    inviter = session.query(UserAccount).filter_by(
                        id=invitation.invited_by_user_id,
                        tenant_id=tenant_id,
                    ).first()
                    if organization is not None:
                        from communications.email_catalog import (
                            queue_invitation_expired_email,
                        )

                        queue_invitation_expired_email(
                            session,
                            tenant_id=tenant_id,
                            recipient=invitation.email,
                            recipient_name=invitation.intended_administrator_name or "Invited user",
                            organization_id=organization.id,
                            organization_name=organization.name,
                            inviter_name=inviter.username if inviter is not None else "Workspace administrator",
                            invitation_id=invitation.id,
                            expires_at=expires_at,
                        )
                    session.commit()
                return _api_error("invitation_expired", "This invitation is no longer available. Ask the workspace owner for a new one.", 410)
            organization = session.query(Organization).filter_by(
                id=invitation.organization_id,
                tenant_id=tenant_id,
            ).first()
            if organization is None:
                return _api_error("invalid_invitation", "This invitation is no longer available. Ask the workspace owner for a new one.", 404)
            onboarding_admin_invitation = invitation.invitation_type == "onboarding_admin"
            if (
                not onboarding_admin_invitation
                and str(organization.status or "").strip().lower() != "active"
            ):
                return _api_error(
                    "invitation_unavailable",
                    "This workspace cannot accept members right now.",
                    409,
                )
            membership_role = (
                "owner"
                if onboarding_admin_invitation
                else AuthRBAC.normalize_role_name(invitation.role)
            )
            if not onboarding_admin_invitation and membership_role not in {"analyst", "auditor"}:
                return _api_error("invitation_unavailable", "This invitation is no longer available.", 409)
            if onboarding_admin_invitation:
                existing_organization_id = str(attributes.get("organization_id") or "").strip()
                if existing_organization_id and existing_organization_id != organization.id:
                    return _api_error("onboarding_already_started", "This account is already linked to another onboarding workspace.", 409)
                if organization.owner_user_id not in {None, user_id}:
                    return _api_error("invitation_unavailable", "This invitation is no longer available.", 409)
                organization.owner_user_id = user_id
                if organization.status != "active":
                    organization.status = "draft"
                attributes["organization_id"] = organization.id
                attributes["onboarding_method"] = organization.onboarding_method
                attributes["invitation_id"] = invitation.id
                attributes["onboarding_entry"] = {
                    "method": organization.onboarding_method,
                    "invitation_id": invitation.id,
                    "assisted_case_id": invitation.assisted_case_id,
                }
                if invitation.assisted_case_id:
                    attributes["assisted_case_id"] = invitation.assisted_case_id
                    assisted_case = session.query(AssistedOnboardingCase).filter_by(
                        id=invitation.assisted_case_id,
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                    ).with_for_update().first()
                    if assisted_case is not None:
                        assisted_case.status = "in_progress"
                        assisted_case.updated_at = _now_utc()
                account.attributes = attributes
                flag_modified(account, "attributes")
            else:
                existing_organization_id = str(attributes.get("organization_id") or "").strip()
                if existing_organization_id and existing_organization_id != organization.id:
                    return _api_error("invitation_unavailable", "This account is already linked to another workspace.", 409)
                attributes["organization_id"] = organization.id
                account.attributes = attributes
                flag_modified(account, "attributes")
            existing = session.query(OrganizationMembership).filter_by(
                organization_id=organization.id,
                tenant_id=tenant_id,
                user_id=user_id,
            ).with_for_update().first()
            if onboarding_admin_invitation:
                if existing is None:
                    existing = OrganizationMembership(
                        id=f"member_{uuid.uuid4().hex[:12]}",
                        tenant_id=tenant_id,
                        user_id=user_id,
                        organization_id=organization.id,
                        role="owner",
                        active=True,
                        created_at=_now_utc(),
                    )
                    session.add(existing)
                else:
                    existing.role = "owner"
                    existing.active = True
            else:
                if existing is None:
                    session.add(OrganizationMembership(
                        id=f"member_{uuid.uuid4().hex[:12]}",
                        tenant_id=tenant_id,
                        user_id=user_id,
                        organization_id=organization.id,
                        role=membership_role,
                        active=True,
                        created_at=_now_utc(),
                    ))
                else:
                    existing.role = membership_role
                    existing.active = True
                bind_organization_role(
                    session,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    user_id=user_id,
                    role_name=membership_role,
                    granted_by=invitation.invited_by_user_id,
                )
            account.roles = AuthRBAC._normalize_roles_for_token([membership_role])
            account.permissions = AuthRBAC._get_permissions_for_roles(account.roles)
            direct_submission = None
            if onboarding_admin_invitation:
                direct_submission = session.query(OnboardingSubmission).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    invitation_id=invitation.id,
                ).with_for_update().one_or_none()
                if direct_submission is not None and (direct_submission.metadata_json or {}).get("direct_access") is True:
                    source_request = session.query(AssistedOnboardingRequest).filter_by(
                        id=(direct_submission.metadata_json or {}).get("source_access_request_id"),
                        status="APPROVED",
                    ).with_for_update().one_or_none()
                    if source_request is None or source_request.work_email != normalized_email:
                        return _api_error("invitation_unavailable", "This approved request is no longer available.", 409)
                    direct_submission.requested_by_user_id = user_id
                    direct_submission.application_status = "APPROVED"
                    direct_submission.organization_verification_status = "VERIFIED"
                    direct_submission.provisioning_status = "PROVISIONING"
                    direct_submission.review_status = "approved"
                    direct_submission.status = "approved"
                    direct_submission.current_step = "complete"
                    direct_submission.submitted_at = direct_submission.submitted_at or _now_utc()
                    direct_submission.updated_at = _now_utc()
                    direct_submission.customer_status_explanation = "Your request was approved. We are preparing your workspace."
                    organization.status = "pending_verification"
                    attributes = dict(account.attributes or {})
                    attributes["onboarding_completed"] = False
                    attributes["onboarding_current_step"] = "complete"
                    attributes["organization_verification"] = {"status": "verified", "source": "approved_public_request"}
                    account.attributes = attributes
                    flag_modified(account, "attributes")
                    workflow = session.query(OrganizationApproval).filter_by(
                        id=direct_submission.activation_workflow_id,
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                    ).with_for_update().one_or_none()
                    if workflow is None:
                        return _api_error("invitation_unavailable", "This approved request is no longer available.", 409)
                    workflow.status = "approved"
                    workflow.approver_id = invitation.invited_by_user_id
                    workflow.reason = "Approved organization request and verified registration certificate."
                    workflow.reviewed_at = source_request.updated_at or _now_utc()
                    job = session.query(OnboardingProvisioningJob).filter_by(
                        tenant_id=tenant_id, organization_id=organization.id,
                    ).with_for_update().one_or_none()
                    if job is None:
                        session.add(OnboardingProvisioningJob(
                            id=f"provision_{uuid.uuid4().hex[:20]}",
                            tenant_id=tenant_id,
                            organization_id=organization.id,
                            submission_id=direct_submission.id,
                            status="queued",
                            attempt_count=0,
                            cycle_number=1,
                            idempotency_key=f"onboarding-provision:{direct_submission.id}",
                            created_at=_now_utc(),
                            updated_at=_now_utc(),
                        ))
            if not onboarding_admin_invitation and str(organization.status or "").strip().lower() == "active":
                attributes = dict(account.attributes or {})
                attributes["onboarding_completed"] = True
                attributes["onboarding_current_step"] = "complete"
                account.attributes = attributes
                flag_modified(account, "attributes")
            invitation.status = "accepted"
            invitation.accepted_by_user_id = user_id
            invitation.accepted_at = _now_utc()
            if invitation.source_access_request_id:
                source_request = session.query(AssistedOnboardingRequest).filter_by(
                    id=invitation.source_access_request_id,
                    requested_organization_id=organization.id,
                    request_type="membership_access",
                ).with_for_update().one_or_none()
                if source_request is not None and source_request.status == "APPROVED":
                    previous_status = source_request.status
                    source_request.status = "FULFILLED"
                    source_request.customer_visible_update = (
                        "Your invitation was accepted and workspace access is active."
                    )
                    source_request.updated_at = invitation.accepted_at
                    event_key = f"membership-access-fulfilled:{invitation.id}"
                    if session.query(AssistedOnboardingRequestEvent.id).filter_by(
                        request_id=source_request.id,
                        idempotency_key=event_key,
                    ).first() is None:
                        session.add(AssistedOnboardingRequestEvent(
                            id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                            request_id=source_request.id,
                            event_type="request_fulfilled",
                            from_status=previous_status,
                            to_status="FULFILLED",
                            actor_user_id=user_id,
                            details={
                                "invitation_id": invitation.id,
                                "organization_id": organization.id,
                                "membership_user_id": user_id,
                                "membership_role": membership_role,
                            },
                            idempotency_key=event_key,
                            created_at=invitation.accepted_at,
                        ))
            if onboarding_admin_invitation and invitation.assisted_case_id and not (
                direct_submission is not None and (direct_submission.metadata_json or {}).get("direct_access") is True
            ):
                assisted_case = session.query(AssistedOnboardingCase).filter_by(
                    id=invitation.assisted_case_id,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                ).with_for_update().one_or_none()
                if assisted_case is not None and assisted_case.source_request_id:
                    source_request = session.query(AssistedOnboardingRequest).filter_by(
                        id=assisted_case.source_request_id,
                    ).with_for_update().one_or_none()
                    if source_request is not None and source_request.status in {
                        "APPROVED",
                        "CONVERTED_TO_CASE",
                    }:
                        previous_status = source_request.status
                        source_request.status = "FULFILLED"
                        source_request.updated_at = invitation.accepted_at
                        event_key = f"invitation-fulfilled:{invitation.id}"
                        existing_event = session.query(AssistedOnboardingRequestEvent.id).filter_by(
                            request_id=source_request.id,
                            idempotency_key=event_key,
                        ).first()
                        if existing_event is None:
                            session.add(AssistedOnboardingRequestEvent(
                                id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                                request_id=source_request.id,
                                event_type="request_fulfilled",
                                from_status=previous_status,
                                to_status="FULFILLED",
                                actor_user_id=user_id,
                                details={
                                    "invitation_id": invitation.id,
                                    "organization_id": organization.id,
                                    "membership_user_id": user_id,
                                    "membership_role": membership_role,
                                },
                                idempotency_key=event_key,
                                created_at=invitation.accepted_at,
                            ))
            from pesaguard.modules.notifications.reminder_lifecycle import (
                cancel_secure_reminders_for_invitation,
            )

            cancel_secure_reminders_for_invitation(session, invitation.id)
            if onboarding_admin_invitation:
                session.add(OnboardingTimelineEvent(
                    id=f"onboard_event_{uuid.uuid4().hex[:20]}",
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    submission_id=None,
                    event_type="invitation_accepted",
                    from_status="INVITED",
                    to_status="PROVISIONING" if direct_submission is not None and (direct_submission.metadata_json or {}).get("direct_access") is True else "IN_PROGRESS",
                    actor_user_id=user_id,
                    visibility="customer",
                    details={"invitation_id": invitation.id},
                    idempotency_key=f"onboarding-invitation-accepted:{invitation.id}",
                    created_at=_now_utc(),
                ))
            elif invitation.invited_by_user_id != user_id:
                inviter = session.query(UserAccount).filter_by(
                    id=invitation.invited_by_user_id,
                    tenant_id=tenant_id,
                    status="active",
                ).with_for_update().one_or_none()
                inviter_attributes = (
                    inviter.attributes
                    if inviter and isinstance(inviter.attributes, dict)
                    else {}
                )
                if (
                    inviter is not None
                    and inviter_attributes.get("email_verified") is True
                    and str(inviter.email or "").strip()
                ):
                    from communications.email_catalog import queue_catalog_email_for_account

                    accepted_at = invitation.accepted_at
                    notification = queue_catalog_email_for_account(
                        session,
                        key="invitation_accepted",
                        tenant_id=tenant_id,
                        account=inviter,
                        event_id=invitation.id,
                        event_timestamp=accepted_at,
                        template_variables={
                            "organization_name": organization.name,
                            "recipient_name": (
                                str(attributes.get("display_name") or "").strip()
                                or account.username
                            ),
                        },
                        details={
                            "invited_member_s_name": (
                                str(attributes.get("display_name") or "").strip()
                                or account.username
                            ),
                            "member_email_address": normalized_email,
                            "organization_name": organization.name,
                            "role_granted": membership_role,
                            "acceptance_timestamp": accepted_at,
                            "inviter_information": (
                                str(inviter_attributes.get("display_name") or "").strip()
                                or inviter.username
                            ),
                            "organization_management_link": (
                                app_url("/dashboard")
                            ),
                        },
                    )
                    if notification is None:
                        raise RuntimeError(
                            "The invitation acceptance notification could not be queued."
                        )
            _add_onboarding_audit(
                session,
                tenant_id,
                user_id,
                "organization.invitation_accepted",
                "organization_invitation",
                invitation.id,
                {"role": membership_role, "type": invitation.invitation_type},
                f"organization.invitation.accept:{invitation.id}",
            )
            session.flush()
            access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
                account,
                user_agent=request.headers.get("User-Agent"),
                ip_address=get_client_ip(request),
                database_session=session,
            )
            _create_session_record(
                account,
                session_id,
                None,
                request.headers.get("User-Agent"),
                get_client_ip(request),
                authentication_method="organization_invitation",
                database_session=session,
            )
            session.flush()
            session.commit()
            _revoke_user_sessions(
                user_id,
                tenant_id,
                "organization invitation accepted",
                exclude_session_id=session_id,
            )
            roles = list(account.roles or [])
            permissions = list(account.permissions or [])
            email_verified = bool((account.attributes or {}).get("email_verified", False))
            onboarding_completed = bool((account.attributes or {}).get("onboarding_completed", False))
            return jsonify({
                "accepted": True,
                "organization_id": organization.id,
                "role": membership_role,
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
                "session_id": session_id,
                "tenant_id": tenant_id,
                "user_id": account.id,
                "username": account.username,
                "roles": roles,
                "permissions": permissions,
                "email_verified": email_verified,
                "onboarding_completed": onboarding_completed,
                "user": {
                    "id": account.id,
                    "username": account.username,
                    "tenant_id": tenant_id,
                    "roles": roles,
                    "permissions": permissions,
                    "email_verified": email_verified,
                    "onboarding_completed": onboarding_completed,
                },
            }), 200
    except SQLAlchemyError:
        logger.exception("Organization invitation acceptance failed (user_id=%s).", user_id)
        return _api_error("invitation_acceptance_failed", "The invitation could not be accepted. Try again.", 503)


@_idempotent_route("/auth/onboarding/complete", methods=["POST"])
@require_auth()
def complete_onboarding():
    principal = getattr(g, "user", None)
    user_id = str(getattr(principal, "user_id", "") or "").strip()
    tenant_id = str(getattr(principal, "tenant_id", "default") or "default").strip() or "default"
    payload = request.get_json(silent=True)
    if (
        not isinstance(payload, dict)
        or set(payload) != {"organization_id"}
        or not isinstance(payload.get("organization_id"), str)
        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", payload["organization_id"].strip())
    ):
        return _api_error("invalid_organization", "Refresh your workspace details and try again.", 400)
    requested_organization_id = payload["organization_id"].strip()
    request_key = str(request.headers.get("Idempotency-Key", "")).strip()
    if request_key and (len(request_key) > 128 or not re.fullmatch(r"[A-Za-z0-9._:-]+", request_key)):
        return _api_error("invalid_idempotency_key", "Refresh and try again with a valid idempotency key.", 400)

    organization_id = ""
    recipient = ""
    try:
        with SessionLocal() as session:
            with session.begin():
                account = session.query(UserAccount).filter_by(
                    id=user_id, tenant_id=tenant_id,
                ).with_for_update().first()
                if account is None:
                    return _api_error("user_not_found", "Authenticated user could not be resolved.", 404)
                attributes = dict(account.attributes or {})
                if not attributes.get("email_verified", False):
                    return _api_error("email_verification_required", "Verify your email before completing onboarding.", 403)
                verification = attributes.get("organization_verification", {})
                verification_status = (
                    str(verification.get("status") or "").strip().lower()
                    if isinstance(verification, dict) else ""
                )
                activation_status = "PENDING_VERIFICATION"
                saved_organization_id = str(attributes.get("organization_id") or "")
                if saved_organization_id != requested_organization_id:
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                organization = session.query(Organization).filter_by(
                    id=requested_organization_id,
                    tenant_id=tenant_id,
                    owner_user_id=user_id,
                ).with_for_update().first()
                if organization is None:
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                membership = session.query(OrganizationMembership).filter_by(
                    tenant_id=tenant_id,
                    user_id=user_id,
                    organization_id=requested_organization_id,
                    active=True,
                ).first()
                if membership is not None and membership.role != "owner":
                    return _api_error("workspace_not_found", "The requested workspace could not be found.", 404)
                submission = session.query(OnboardingSubmission).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                ).order_by(OnboardingSubmission.created_at.desc()).first()
                if verification_status in {"verified", "not_required"}:
                    if (
                        submission is not None
                        and submission.application_status == "ACTIVE"
                        and submission.provisioning_status == "ACTIVE"
                        and organization.status == "active"
                    ):
                        activation_status = "ACTIVE"
                    elif submission is not None and submission.application_status in {
                        "APPROVED",
                        "PROVISIONING",
                    }:
                        activation_status = "PENDING_PROVISIONING"
                    else:
                        activation_status = "PENDING_APPROVAL"
                if attributes.get("onboarding_completed", False):
                    organization_id = organization.id
                else:
                    try:
                        data = _default_onboarding_data(account, account.username)
                        data.update(_read_onboarding_draft(attributes))
                    except (ValueError, TypeError):
                        return _api_error("onboarding_draft_unavailable", "Saved onboarding data could not be loaded.", 500)
                    issue = _validate_onboarding_data(data)
                    if issue:
                        return _api_error("invalid_onboarding_data", issue["message"], 400, issue)
                    required_profile_fields = {
                        "organization_name": "Enter your legal organization name before completing setup.",
                        "organization_type": "Choose an organization type before completing setup.",
                        "registration_number": "Enter the business registration number before completing setup.",
                        "tax_identifier": "Enter the KRA PIN or Tax ID before completing setup.",
                        "contact_phone": "Enter a valid contact phone number before completing setup.",
                        "region": "Enter the county or region before completing setup.",
                        "city": "Enter the town or city before completing setup.",
                        "workspace_name": "Enter a workspace name before completing setup.",
                        "workspace_slug": "Set a valid workspace identifier before completing setup.",
                    }
                    missing_profile = next(
                        (field for field in required_profile_fields if not str(data.get(field) or "").strip()),
                        None,
                    )
                    if missing_profile:
                        issue = {
                            "field": missing_profile,
                            "message": required_profile_fields[missing_profile],
                        }
                        return _api_error("invalid_onboarding_data", issue["message"], 400, issue)
                    if not data.get("terms_accepted"):
                        issue = {"field": "terms_accepted", "message": "Accept the Terms of Service and Privacy Policy to complete setup."}
                        return _api_error("invalid_onboarding_data", issue["message"], 400, issue)
                    organization_name = str(data.get("workspace_name") or data["organization_name"]).strip()
                    slug = str(data.get("workspace_slug") or "").strip().lower()
                    if not slug:
                        slug = re.sub(r"[^a-z0-9]+", "-", organization_name.lower()).strip("-") or f"workspace-{user_id[:8].lower()}"
                    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", slug):
                        issue = {"field": "workspace_slug", "message": "Use 1 to 63 lowercase letters, numbers, or hyphens for the workspace identifier."}
                        return _api_error("invalid_onboarding_data", issue["message"], 400, issue)
                    duplicate = session.query(Organization).filter_by(tenant_id=tenant_id, slug=slug).first()
                    if duplicate is not None and duplicate.owner_user_id != user_id:
                        return _api_error("workspace_slug_unavailable", "This workspace identifier is already in use.", 409, {"field": "workspace_slug"})
                    organization = organization or duplicate or session.query(Organization).filter_by(
                        tenant_id=tenant_id, owner_user_id=user_id,
                    ).with_for_update().first()
                    if organization is None:
                        organization = Organization(
                            id=f"org_{uuid.uuid4().hex[:12]}",
                            tenant_id=tenant_id,
                            name=organization_name[:160],
                            slug=slug,
                            owner_user_id=user_id,
                            status={
                                "ACTIVE": "active",
                                "PENDING_VERIFICATION": "pending_verification",
                                "PENDING_APPROVAL": "pending_approval",
                                "PENDING_PROVISIONING": "pending_provisioning",
                            }[activation_status],
                            settings={
                                "default_currency": data.get("default_currency") or "KES",
                                "time_zone": data.get("time_zone") or "Africa/Nairobi",
                                "selected_source_ids": data.get("selected_source_ids", []),
                                "selected_service_ids": data.get("selected_service_ids", []),
                                "business_profile": {
                                    "industry": str(data.get("industry") or "")[:100],
                                    "organization_type": str(data.get("organization_type") or "")[:80],
                                    "use_cases": [
                                        item for item in data.get("use_cases", [])
                                        if isinstance(item, str)
                                    ][:20],
                                },
                                "onboarding_configuration": encrypt_value({
                                    "financial_source_configurations": data.get("financial_source_configurations", {}),
                                    "mpesa_configuration_draft": data.get("mpesa_configuration_draft", {}),
                                    "reconciliation_draft": data.get("reconciliation_draft"),
                                    "monthly_volume": data.get("monthly_volume", ""),
                                    "record_source": data.get("record_source", ""),
                                }),
                            },
                            created_at=_now_utc(),
                            updated_at=_now_utc(),
                        )
                        session.add(organization)
                        session.flush()
                    else:
                        organization.name = organization_name[:160]
                        organization.slug = slug
                        organization.status = {
                            "ACTIVE": "active",
                            "PENDING_VERIFICATION": "pending_verification",
                            "PENDING_APPROVAL": "pending_approval",
                            "PENDING_PROVISIONING": "pending_provisioning",
                        }[activation_status]
                        organization_settings = dict(organization.settings or {})
                        organization_settings.update({
                            "default_currency": data.get("default_currency") or "KES",
                            "time_zone": data.get("time_zone") or "Africa/Nairobi",
                            "selected_source_ids": data.get("selected_source_ids", []),
                            "selected_service_ids": data.get("selected_service_ids", []),
                            "business_profile": {
                                "industry": str(data.get("industry") or "")[:100],
                                "organization_type": str(data.get("organization_type") or "")[:80],
                                "use_cases": [
                                    item for item in data.get("use_cases", [])
                                    if isinstance(item, str)
                                ][:20],
                            },
                            "onboarding_configuration": encrypt_value({
                                "financial_source_configurations": data.get("financial_source_configurations", {}),
                                "mpesa_configuration_draft": data.get("mpesa_configuration_draft", {}),
                                "reconciliation_draft": data.get("reconciliation_draft"),
                                "monthly_volume": data.get("monthly_volume", ""),
                                "record_source": data.get("record_source", ""),
                            }),
                        })
                        organization.settings = organization_settings
                    organization_id = organization.id
                    activated_at = _now_utc().isoformat()
                    organization_settings = dict(organization.settings or {})
                    organization_state = _onboarding_state(
                        data,
                        "complete",
                        verification_status,
                        last_saved_at=activated_at,
                        activation_status=activation_status,
                    )
                    organization_settings["onboarding_state"] = organization_state
                    organization_settings["activation"] = {
                        "status": activation_status,
                        "completed_at": activated_at,
                        **(
                            {
                                "activated_at": activated_at,
                                "activated_by_user_id": user_id,
                            }
                            if activation_status == "ACTIVE" else {}
                        ),
                    }
                    membership = session.query(OrganizationMembership).filter_by(
                        tenant_id=tenant_id, user_id=user_id, organization_id=organization_id,
                    ).first()
                    if membership is None:
                        membership = OrganizationMembership(
                            id=f"member_{uuid.uuid4().hex[:12]}",
                            tenant_id=tenant_id,
                            user_id=user_id,
                            organization_id=organization_id,
                            role="owner",
                            active=True,
                            created_at=_now_utc(),
                        )
                        session.add(membership)
                    else:
                        membership.role = "owner"
                        membership.active = True
                    mpesa_integrations = session.query(MpesaIntegration).filter_by(
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                    ).order_by(MpesaIntegration.environment, MpesaIntegration.account_type).all()
                    organization_settings["dashboard_state"] = {
                        "currency": organization_settings.get("default_currency") or "KES",
                        "time_zone": organization_settings.get("time_zone") or "Africa/Nairobi",
                        "mpesa": {
                            "configuration_status": "saved" if mpesa_integrations else "not_configured",
                            "accounts": [
                                {
                                    "channel": integration.account_type.lower()
                                    if integration.account_type in {"PAYBILL", "BUY_GOODS"}
                                    else "unknown",
                                    "environment": integration.environment
                                    if integration.environment in {"sandbox", "production"}
                                    else "sandbox",
                                    "connection_status": integration.status
                                    if integration.status in {"connected", "failed"}
                                    else "unknown",
                                }
                                for integration in mpesa_integrations
                            ],
                        },
                        "security_access": {
                            "owner_user_id": user_id,
                            "owner_role": "owner",
                            "owner_email_verified": True,
                        },
                    }
                    organization.settings = organization_settings
                    session.add(ActionAuditEntry(
                        id=f"audit_{uuid.uuid4().hex[:32]}",
                        tenant_id=tenant_id,
                        actor=user_id,
                        action=(
                            "onboarding.workspace_activated"
                            if activation_status == "ACTIVE"
                            else "onboarding.workspace_completed"
                        ),
                        category="configuration",
                        outcome="success",
                        resource_type="organization",
                        resource_id=organization_id,
                        details={
                            "activation_status": activation_status,
                            "current_step": "complete",
                        },
                        idempotency_key=f"onboarding.complete:{organization_id}",
                        created_at=_now_utc(),
                    ))
                    attributes.update({
                        "organization_id": organization_id,
                        "onboarding_completed": True,
                        "onboarding_current_step": "complete",
                        "onboarding_activation": {
                            "status": activation_status,
                            "completed_at": activated_at,
                            **(
                                {"activated_at": activated_at}
                                if activation_status == "ACTIVE" else {}
                            ),
                        },
                        "onboarding_completion": {
                            "idempotency_key": request_key or uuid.uuid4().hex,
                            "organization_id": organization_id,
                            "completed_at": _now_utc().isoformat(),
                        },
                    })
                if organization.status not in {"suspended", "deactivated", "terminated", "rejected"}:
                    next_organization_status = {
                        "ACTIVE": "active",
                        "PENDING_VERIFICATION": "pending_verification",
                        "PENDING_APPROVAL": "pending_approval",
                        "PENDING_PROVISIONING": "pending_provisioning",
                    }[activation_status]
                    previous_organization_status = organization.status
                    organization.status = next_organization_status
                    organization.updated_at = _now_utc()
                    if (
                        next_organization_status == "pending_approval"
                        and previous_organization_status != "pending_approval"
                    ):
                        session.add(TenantLifecycleEvent(
                            id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
                            tenant_id=tenant_id,
                            organization_id=organization.id,
                            event_type="approval_required",
                            reason="Organization setup is complete and awaits application approval.",
                            actor_user_id=user_id,
                            created_at=_now_utc(),
                        ))
                onboarding_activation = dict(attributes.get("onboarding_activation") or {})
                onboarding_activation.update({
                    "status": activation_status,
                    "updated_at": _now_utc().isoformat(),
                })
                if activation_status != "ACTIVE":
                    onboarding_activation.pop("activated_at", None)
                attributes["onboarding_activation"] = onboarding_activation
                account.attributes = attributes
                recipient = account.email or ""
                if recipient and activation_status == "ACTIVE":
                    notification = attributes.get("onboarding_notification", {})
                    if not isinstance(notification, dict):
                        notification = {}
                    if notification.get("status") != "accepted":
                        if not _enqueue_workspace_activation_email(
                            session,
                            organization=organization,
                            owner=account,
                        ):
                            raise RuntimeError("Workspace activation email could not be queued.")
                        queued_notification = _activation_email_notification(
                            session,
                            tenant_id=tenant_id,
                            organization=organization,
                            owner=account,
                        )
                        if queued_notification is None:
                            raise RuntimeError("Workspace activation email could not be found after queuing.")
                        attributes["onboarding_notification"] = {
                            "status": queued_notification.status,
                            "notification_id": queued_notification.id,
                            "updated_at": _now_utc().isoformat(),
                        }
                        account.attributes = attributes
                elif recipient:
                    attributes["onboarding_notification"] = {
                        "status": "skipped",
                        "reason": "verification_pending",
                        "updated_at": _now_utc().isoformat(),
                    }
                    account.attributes = attributes
                else:
                    attributes["onboarding_notification"] = {
                        "status": "skipped",
                        "reason": "missing_recipient",
                        "updated_at": _now_utc().isoformat(),
                    }
                    account.attributes = attributes
        return jsonify({
            "onboarding_required": False,
            "organization_id": organization_id,
            "onboarding_completed": True,
            "activation_status": activation_status,
        }), 200
    except RuntimeError:
        logger.exception("Atomic onboarding completion notification queue failed (user_id=%s).", user_id)
        return _api_error("onboarding_notification_queue_failed", "Workspace setup could not be completed. Retry safely.", 503)
    except SQLAlchemyError:
        logger.exception("Atomic onboarding completion failed (user_id=%s).", user_id)
        return _api_error("onboarding_completion_failed", "Workspace setup could not be completed. Retry safely.", 503)


def _serialize_account_profile(account: UserAccount, identity: Optional[UserIdentity]) -> Dict[str, Any]:
    attributes = dict(account.attributes or {})
    return {
        "user_id": account.id,
        "username": account.username,
        "email": account.email,
        "email_verified": (
            bool(identity.email_verified)
            if identity is not None
            else bool(attributes.get("email_verified", False))
        ),
        "first_name": identity.first_name if identity is not None else attributes.get("first_name"),
        "last_name": identity.last_name if identity is not None else attributes.get("last_name"),
        "display_name": (
            identity.display_name
            if identity is not None and identity.display_name
            else attributes.get("display_name") or account.username
        ),
        "phone": identity.phone if identity is not None else attributes.get("phone"),
        "onboarding_completed": bool(attributes.get("onboarding_completed", False)),
        "status": account.status,
        "created_at": account.created_at.isoformat() if account.created_at else None,
    }


def _account_lifecycle_payload(record: AccountLifecycleRequest) -> Dict[str, Any]:
    return {
        "request_id": record.id,
        "tenant_id": record.tenant_id,
        "user_id": record.user_id,
        "request_type": record.request_type,
        "status": record.status,
        "reason": decrypt_value(record.reason),
        "reviewed_by": record.reviewed_by,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        "resolved_at": record.resolved_at.isoformat() if record.resolved_at else None,
        "review_reason": decrypt_value(record.review_reason) if record.review_reason else None,
    }


@_idempotent_route("/auth/account/profile", methods=["GET"])
@require_auth()
def get_account_profile():
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        if account is None:
            return _api_error("account_unavailable", "The account profile is unavailable.", 403)
        identity = session.query(UserIdentity).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
        ).one_or_none()
        return _api_success({"profile": _serialize_account_profile(account, identity)}, 200)


@_idempotent_route("/auth/account/profile", methods=["PATCH"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_account_profile_update")
@require_auth()
def update_account_profile():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        return _api_error("invalid_request", "A non-empty JSON object is required.", 400)
    allowed_fields = {"first_name", "last_name", "display_name", "phone"}
    if set(payload) - allowed_fields:
        return _api_error("invalid_profile_fields", "Only personal profile fields can be changed here.", 400)

    values: Dict[str, Optional[str]] = {}
    limits = {"first_name": 128, "last_name": 128, "display_name": 255, "phone": 32}
    for field, raw_value in payload.items():
        if not isinstance(raw_value, str):
            return _api_error("invalid_profile_field", f"{field} must be a string.", 400)
        value = raw_value.strip()
        if len(value) > limits[field] or any(ord(char) < 32 for char in value):
            return _api_error("invalid_profile_field", f"{field} is invalid or too long.", 400)
        if field == "phone" and value and not re.fullmatch(r"\+[1-9][0-9]{7,14}", value):
            return _api_error("invalid_phone", "Enter a phone number in international E.164 format.", 400)
        values[field] = value or None

    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
            status="active",
        ).with_for_update().one_or_none()
        if account is None:
            return _api_error("account_unavailable", "The account profile cannot be changed.", 403)

        identity = session.query(UserIdentity).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
        ).with_for_update().one_or_none()
        attributes = dict(account.attributes or {})
        if identity is None:
            identity = _upsert_user_identity(
                session,
                account,
                email_verified=bool(attributes.get("email_verified", False)),
                first_name=attributes.get("first_name"),
                last_name=attributes.get("last_name"),
                display_name=attributes.get("display_name") or account.username,
                phone=attributes.get("phone"),
            )

        changed_fields = []
        for field in ("first_name", "last_name", "phone"):
            if field in values and getattr(identity, field) != values[field]:
                setattr(identity, field, values[field])
                attributes[field] = values[field]
                changed_fields.append(field)
                if field == "phone":
                    identity.phone_verified = False
                    identity.phone_verified_at = None

        if "display_name" in values:
            display_name = values["display_name"] or " ".join(
                part for part in (identity.first_name, identity.last_name) if part
            )
            if not display_name:
                display_name = account.username
            if identity.display_name != display_name:
                identity.display_name = display_name
                attributes["display_name"] = display_name
                changed_fields.append("display_name")

        if changed_fields:
            identity.updated_at = _now_utc()
            account.attributes = attributes
            account.updated_at = _now_utc()
            session.add(ActionAuditEntry(
                tenant_id=tenant_id,
                actor=principal.user_id,
                actor_id=principal.user_id,
                actor_type="user",
                action="account.profile.updated",
                category="configuration",
                outcome="success",
                resource_type="user_identity",
                resource_id=principal.user_id,
                details={"changed_fields": sorted(changed_fields)},
                idempotency_key=f"account-profile:{principal.user_id}:{uuid.uuid4().hex}",
            ))
        session.commit()
        return _api_success({"profile": _serialize_account_profile(account, identity)}, 200)
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Account profile update failed (user_id=%s).", principal.user_id)
        return _api_error("account_profile_unavailable", "The profile could not be updated. Retry safely.", 503)
    finally:
        session.close()


@_idempotent_route("/auth/account/preferences", methods=["GET"])
@require_auth()
def get_account_preferences():
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        if account is None or not account.email:
            return _api_error("account_unavailable", "Account notification preferences are unavailable.", 403)
        recipient = _normalize_registration_email(account.email)
        preference = session.query(CommunicationPreference).filter_by(
            tenant_id=tenant_id,
            recipient=recipient,
        ).one_or_none()
        consent = session.query(CommunicationConsent).filter_by(
            tenant_id=tenant_id,
            recipient=recipient,
            channel="email",
        ).one_or_none()
        enabled = bool(
            preference
            and preference.marketing_opt_in
            and consent
            and consent.granted
            and consent.purpose == "marketing"
        )
        return _api_success({
            "product_emails": enabled,
            "security_emails_required": True,
            "email_verified": bool((account.attributes or {}).get("email_verified", False)),
        }, 200)


@_idempotent_route("/auth/account/preferences", methods=["PATCH"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_account_preferences_update")
@require_auth()
def update_account_preferences():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"product_emails"} or not isinstance(payload["product_emails"], bool):
        return _api_error("invalid_preferences", "product_emails must be a boolean.", 400)

    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    recipient = None
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
            status="active",
        ).with_for_update().one_or_none()
        if account is None or not account.email:
            return _api_error("account_unavailable", "Account notification preferences cannot be changed.", 403)
        attributes = dict(account.attributes or {})
        if payload["product_emails"] and attributes.get("email_verified") is not True:
            return _api_error("email_verification_required", "Verify your email before enabling product emails.", 403)

        recipient = _normalize_registration_email(account.email)
        preference = session.query(CommunicationPreference).filter_by(
            tenant_id=tenant_id,
            recipient=recipient,
        ).with_for_update().one_or_none()
        if preference is None:
            preference = CommunicationPreference(
                id=f"preference_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                recipient=recipient,
                channels=["email"],
            )
            session.add(preference)
        preference.marketing_opt_in = int(payload["product_emails"])
        if payload["product_emails"]:
            channels = set(preference.channels or [])
            channels.add("email")
            preference.channels = sorted(channels)

        consent = session.query(CommunicationConsent).filter_by(
            tenant_id=tenant_id,
            recipient=recipient,
            channel="email",
        ).with_for_update().one_or_none()
        if consent is None:
            consent = CommunicationConsent(
                id=f"consent_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                recipient=recipient,
                channel="email",
                purpose="marketing",
            )
            session.add(consent)
        consent.purpose = "marketing"
        consent.granted = int(payload["product_emails"])
        consent.source = "authenticated_account_preferences"
        consent.updated_at = _now_utc()
        preference.updated_at = _now_utc()
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=principal.user_id,
            actor_id=principal.user_id,
            actor_type="user",
            action="account.notification_preferences.updated",
            category="configuration",
            outcome="success",
            resource_type="user_account",
            resource_id=principal.user_id,
            details={"product_emails": payload["product_emails"]},
            idempotency_key=f"account-notification-preferences:{principal.user_id}:{uuid.uuid4().hex}",
        ))
        session.commit()
        return _api_success({
            "product_emails": bool(preference.marketing_opt_in and consent.granted),
            "security_emails_required": True,
            "email_verified": True,
        }, 200)
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Account notification preferences update failed (user_id=%s).", principal.user_id)
        return _api_error("account_preferences_unavailable", "Notification preferences could not be updated. Retry safely.", 503)
    finally:
        session.close()


@_idempotent_route("/auth/account/whatsapp-preferences", methods=["GET", "PATCH"])
@rate_limit(max_requests_per_minute=15, tokens_per_request=1, endpoint_name="auth_account_whatsapp_preferences")
@require_auth()
def account_whatsapp_preferences():
    from pesaguard_backend_pipeline.communications.whatsapp_alerts import (
        parse_preference_payload,
        preference_state,
    )

    principal = get_current_user()
    if getattr(principal, "principal_type", None) != "user":
        return _api_error("account_unavailable", "A signed-in user is required.", 403)
    update = None
    if request.method == "PATCH":
        try:
            update = parse_preference_payload(request.get_json(silent=True))
        except ValueError as exc:
            return _api_error("invalid_preferences", str(exc), 400)
    with SessionLocal() as session:
        account_query = session.query(UserAccount).filter_by(
            id=principal.user_id, tenant_id=principal.tenant_id, status="active",
        )
        if update is not None:
            account_query = account_query.with_for_update()
        account = account_query.one_or_none()
        if account is None:
            return _api_error("account_unavailable", "The account preferences cannot be accessed.", 403)
        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        organization_id = principal.organization_id or attributes.get("organization_id")
        if not isinstance(organization_id, str) or not organization_id:
            organization_id = None
        try:
            result = preference_state(session, account, organization_id, update=update)
            if update is not None:
                session.add(ActionAuditEntry(
                    tenant_id=principal.tenant_id,
                    actor=principal.user_id,
                    actor_id=principal.user_id,
                    actor_type="user",
                    action="account.whatsapp_preferences.updated",
                    category="configuration",
                    outcome="success",
                    resource_type="user_account",
                    resource_id=principal.user_id,
                    details={"organization_id": organization_id, "whatsapp_opt_in": result["whatsapp_opt_in"]},
                    idempotency_key=f"account-whatsapp:{principal.user_id}:{uuid.uuid4().hex}",
                ))
                session.commit()
        except PermissionError as exc:
            return _api_error("whatsapp_unavailable", str(exc), 403)
        except SQLAlchemyError:
            session.rollback()
            return _api_error("whatsapp_preferences_unavailable", "Notification preferences could not be saved.", 503)
        return _api_success(result, 200)


@_idempotent_route("/auth/account/activity", methods=["GET"])
@rate_limit(max_requests_per_minute=30, tokens_per_request=1, endpoint_name="auth_account_activity")
@require_auth()
def get_account_activity():
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    raw_limit = request.args.get("limit", "50")
    try:
        limit = max(1, min(int(raw_limit), 100))
    except (TypeError, ValueError):
        return _api_error("invalid_limit", "limit must be an integer between 1 and 100.", 400)

    with SessionLocal() as session:
        entries = (
            session.query(ActionAuditEntry)
            .filter(
                ActionAuditEntry.tenant_id == tenant_id,
                or_(
                    ActionAuditEntry.actor == principal.user_id,
                    ActionAuditEntry.actor_id == principal.user_id,
                ),
            )
            .order_by(ActionAuditEntry.created_at.desc(), ActionAuditEntry.id.desc())
            .limit(limit)
            .all()
        )
        return _api_success({
            "items": [{
                "id": entry.id,
                "action": entry.action,
                "category": entry.category,
                "outcome": entry.outcome,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
            } for entry in entries],
        }, 200)


@_idempotent_route("/auth/account/lifecycle-requests", methods=["GET"])
@require_auth()
def list_account_lifecycle_requests():
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    with SessionLocal() as session:
        records = (
            session.query(AccountLifecycleRequest)
            .filter_by(tenant_id=tenant_id, user_id=principal.user_id)
            .order_by(AccountLifecycleRequest.created_at.desc())
            .limit(50)
            .all()
        )
        return _api_success({"requests": [_account_lifecycle_payload(record) for record in records]}, 200)


@_idempotent_route("/auth/account/lifecycle-requests", methods=["POST"])
@rate_limit(max_requests_per_minute=2, tokens_per_request=1, endpoint_name="auth_account_lifecycle_request")
@require_auth()
def create_account_lifecycle_request():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"request_type", "reason", "confirmation"}:
        return _api_error("invalid_request", "request_type, reason, and confirmation are required.", 400)
    request_type = payload.get("request_type")
    if request_type not in {"deactivation", "deletion"}:
        return _api_error("invalid_request_type", "Choose deactivation or deletion.", 400)
    reason = payload.get("reason")
    if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 1000:
        return _api_error("invalid_reason", "Provide a reason between 10 and 1,000 characters.", 400)
    expected_confirmation = f"REQUEST ACCOUNT {request_type.upper()}"
    if payload.get("confirmation") != expected_confirmation:
        return _api_error("confirmation_required", f"Enter {expected_confirmation} to confirm this request.", 400)

    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
            status="active",
        ).with_for_update().one_or_none()
        if account is None:
            return _api_error("account_unavailable", "An account lifecycle request cannot be created.", 403)

        existing = session.query(AccountLifecycleRequest).filter(
            AccountLifecycleRequest.tenant_id == tenant_id,
            AccountLifecycleRequest.user_id == principal.user_id,
            AccountLifecycleRequest.status == "pending_review",
        ).with_for_update().one_or_none()
        if existing is not None:
            return _api_error(
                "lifecycle_request_already_pending",
                "An account lifecycle request is already awaiting review.",
                409,
                {
                    "request_id": existing.id,
                    "request_type": existing.request_type,
                    "status": existing.status,
                },
            )

        now = _now_utc()
        record = AccountLifecycleRequest(
            id=f"account_lifecycle_{uuid.uuid4().hex}",
            tenant_id=tenant_id,
            user_id=principal.user_id,
            request_type=request_type,
            status="pending_review",
            reason=encrypt_value(reason.strip()),
            created_at=now,
            updated_at=now,
        )
        session.add(record)
        session.flush()
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=principal.user_id,
            actor_id=principal.user_id,
            actor_type="user",
            action=f"account.{request_type}.requested",
            category="compliance",
            outcome="success",
            resource_type="account_lifecycle_request",
            resource_id=record.id,
            details={"request_type": request_type, "status": "pending_review"},
            idempotency_key=f"account-lifecycle-request:{record.id}",
        ))
        session.commit()
        return _api_success({
            "request": _account_lifecycle_payload(record),
            "access_unchanged": True,
        }, 201)
    except IntegrityError:
        session.rollback()
        with SessionLocal() as lookup_session:
            existing = lookup_session.query(AccountLifecycleRequest).filter_by(
                tenant_id=tenant_id,
                user_id=principal.user_id,
                status="pending_review",
            ).one_or_none()
        if existing is not None:
            return _api_error(
                "lifecycle_request_already_pending",
                "An account lifecycle request is already awaiting review.",
                409,
                {
                    "request_id": existing.id,
                    "request_type": existing.request_type,
                    "status": existing.status,
                },
            )
        logger.exception("Account lifecycle request creation failed (user_id=%s).", principal.user_id)
        return _api_error("lifecycle_request_unavailable", "The request could not be saved. Retry safely.", 503)
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Account lifecycle request creation failed (user_id=%s).", principal.user_id)
        return _api_error("lifecycle_request_unavailable", "The request could not be saved. Retry safely.", 503)
    finally:
        session.close()


@_idempotent_route("/auth/account/lifecycle-requests/<request_id>/cancel", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_account_lifecycle_cancel")
@require_auth()
def cancel_account_lifecycle_request(request_id: str):
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    session = SessionLocal()
    try:
        record = session.query(AccountLifecycleRequest).filter_by(
            id=request_id,
            tenant_id=tenant_id,
            user_id=principal.user_id,
        ).with_for_update().one_or_none()
        if record is None:
            return _api_error("lifecycle_request_not_found", "The account lifecycle request was not found.", 404)
        if record.status != "pending_review":
            return _api_error("invalid_lifecycle_transition", "Only a request awaiting review can be cancelled.", 409)
        record.status = "cancelled"
        record.updated_at = _now_utc()
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=principal.user_id,
            actor_id=principal.user_id,
            actor_type="user",
            action="account.lifecycle_request.cancelled",
            category="compliance",
            outcome="success",
            resource_type="account_lifecycle_request",
            resource_id=record.id,
            details={"request_type": record.request_type, "previous_status": "pending_review"},
            idempotency_key=f"account-lifecycle-cancel:{record.id}",
        ))
        session.commit()
        return _api_success({"request": _account_lifecycle_payload(record)}, 200)
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Account lifecycle request cancellation failed (user_id=%s).", principal.user_id)
        return _api_error("lifecycle_request_unavailable", "The request could not be cancelled. Retry safely.", 503)
    finally:
        session.close()


@_idempotent_route("/auth/account/email/change/request", methods=["POST"])
@rate_limit(max_requests_per_minute=3, tokens_per_request=1, endpoint_name="auth_email_change_request")
@require_auth()
@require_privileged_operation_mfa
def request_account_email_change():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    new_email = _normalize_registration_email(payload.get("email"))
    if not new_email:
        return _api_error("invalid_email", "A valid email address is required.", 400)
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
        ).with_for_update().one_or_none()
        if account is None or account.status != "active":
            return _api_error("account_unavailable", "The account email cannot be changed.", 403)
        attributes = dict(account.attributes or {})
        if attributes.get("email_verified") is not True:
            return _api_error("email_verification_required", "Verify your current email before changing it.", 403)
        if not account.email or _normalize_registration_email(account.email) == new_email:
            return _api_error("email_unchanged", "Choose a different email address.", 400)
        existing_account = session.query(UserAccount.id).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.email == new_email,
            UserAccount.id != account.id,
        ).first()
        existing_identity = session.query(UserIdentity.user_id).filter(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.email == new_email,
            UserIdentity.user_id != account.id,
        ).first()
        if existing_account is not None or existing_identity is not None:
            return _api_error("email_already_in_use", "That email address is already associated with an account.", 409)
        try:
            challenge, code = issue_otp(
                session,
                tenant_id=tenant_id,
                recipient=new_email,
                purpose="email_change",
                ttl_seconds=300,
                context={
                    "user_id": account.id,
                    "original_email_hash": _password_reset_token_hash(account.email, account.id),
                },
                ip_address=get_client_ip(request),
            )
        except OtpRateLimited as exc:
            session.rollback()
            return jsonify({
                "error": "COOLDOWN_ACTIVE" if exc.reason == "resend_cooldown" else "RESEND_RATE_LIMITED",
                "retryAfterSeconds": exc.retry_after_seconds,
            }), 429
        account_id = account.id
        session.commit()
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Email change verification could not be initialized (user_id=%s).", principal.user_id)
        return _api_error("email_change_unavailable", "Email change verification is temporarily unavailable.", 503)
    finally:
        session.close()

    try:
        delivery = send_email_change_verification_email(
            to=new_email,
            code=code,
            user_id=account_id,
            challenge_id=challenge.id,
        )
    except Exception as error:
        logger.error(
            "Email change verification delivery failed (user_id=%s, error_type=%s).",
            account_id,
            type(error).__name__,
        )
        delivery = MailResult(False, error_code="EMAIL_DELIVERY_FAILED")
    if not delivery.ok:
        with SessionLocal() as update_session:
            pending = update_session.query(CommunicationOtpChallenge).filter_by(
                id=challenge.id,
                tenant_id=tenant_id,
            ).one_or_none()
            if pending is not None:
                context = dict(pending.context_json or {})
                context["delivery_failed"] = True
                pending.context_json = context
                update_session.commit()
        return jsonify({
            "status": "accepted",
            "verification_session_id": challenge.id,
            "masked_email": _mask_email(new_email),
            "delivery_status": "FAILED",
            "expires_in_seconds": 300,
            "resend_cooldown_seconds": 60,
        }), 202
    return jsonify({
        "status": "verification_required",
        "verification_session_id": challenge.id,
        "masked_email": _mask_email(new_email),
        "delivery_status": "SENT",
        "expires_in_seconds": 300,
        "resend_cooldown_seconds": 60,
        **({"verification_code": code} if _allow_test_verification_tokens() else {}),
    }), 202


@_idempotent_route("/auth/account/email/change/verify", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_email_change_verify")
@require_auth()
@require_privileged_operation_mfa
def verify_account_email_change():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    challenge_id = str(payload.get("verification_session_id") or "").strip()
    code = str(payload.get("code") or "").strip()
    if not re.fullmatch(r"otp_[A-Za-z0-9]{16,64}", challenge_id) or not re.fullmatch(r"[0-9]{6}", code):
        return _api_error("invalid_verification", "A valid verification session and six-digit code are required.", 400)
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "default").strip() or "default"
    now = _now_utc()
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=principal.user_id,
            tenant_id=tenant_id,
        ).with_for_update().one_or_none()
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=challenge_id,
            tenant_id=tenant_id,
            purpose="email_change",
        ).with_for_update().one_or_none()
        context = dict(challenge.context_json or {}) if challenge is not None else {}
        if (
            account is None
            or account.status != "active"
            or challenge is None
            or context.get("user_id") != account.id
            or not account.email
        ):
            return _api_error("invalid_verification", "The email change verification is unavailable or expired.", 400)
        previous_email = _normalize_registration_email(account.email)
        if not verify_otp(session, challenge, code, now=now):
            session.commit()
            return _api_error("invalid_verification", "The email change verification is invalid or expired.", 400)
        original_hash = context.get("original_email_hash")
        if (
            not isinstance(original_hash, str)
            or not hmac.compare_digest(
                original_hash,
                _password_reset_token_hash(account.email, account.id),
            )
        ):
            session.commit()
            return _api_error("email_change_conflict", "The account email changed after verification began.", 409)
        new_email = challenge.recipient
        existing_identity = session.query(UserIdentity.user_id).filter(
            UserIdentity.tenant_id == tenant_id,
            UserIdentity.email == new_email,
            UserIdentity.user_id != account.id,
        ).first()
        existing_account = session.query(UserAccount.id).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.email == new_email,
            UserAccount.id != account.id,
        ).first()
        if existing_identity is not None or existing_account is not None:
            session.commit()
            return _api_error("email_already_in_use", "That email address is already associated with an account.", 409)
        account.email = new_email
        account.updated_at = now
        attributes = dict(account.attributes or {})
        attributes["email_verified"] = True
        account.attributes = attributes
        _upsert_user_identity(
            session,
            account,
            email_verified=True,
            email_verified_at=now,
        )
        from pesaguard_backend_pipeline.communications.mailer import queue_account_email_changed_email

        notification = queue_account_email_changed_email(
            session,
            tenant_id=tenant_id,
            user_id=account.id,
            organization_id=(
                attributes.get("organization_id")
                if isinstance(attributes.get("organization_id"), str)
                else None
            ),
            recipient=new_email,
            recipient_name=(
                str(attributes.get("display_name") or "").strip()
                or account.username
            ),
            event_id=challenge.id,
            changed_at=now,
            **({"admin_account": True} if AuthRBAC.has_role(account, "super-admin") else {}),
        )
        previous_notification = queue_account_email_changed_email(
            session,
            tenant_id=tenant_id,
            user_id=account.id,
            organization_id=(
                attributes.get("organization_id")
                if isinstance(attributes.get("organization_id"), str)
                else None
            ),
            recipient=previous_email,
            recipient_name=(
                str(attributes.get("display_name") or "").strip()
                or account.username
            ),
            event_id=challenge.id,
            changed_at=now,
            **({"admin_account": True} if AuthRBAC.has_role(account, "super-admin") else {}),
            recipient_role="previous",
        )
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=account.id,
            actor_type="user",
            action="account.email_changed",
            category="authentication",
            outcome="success",
            resource_type="user_identity",
            resource_id=account.id,
            details={
                "email_hash": _password_reset_token_hash(new_email, account.id),
                "previous_email_hash": _password_reset_token_hash(previous_email, account.id),
            },
            idempotency_key=f"account.email_changed:{challenge.id}",
        ))
        session.commit()
        return jsonify({
            "status": "email_changed",
            "email": new_email,
            "email_verified": True,
            "notification_status": (
                "queued" if notification is not None and previous_notification is not None else "skipped"
            ),
        }), 200
    except IntegrityError:
        session.rollback()
        return _api_error("email_already_in_use", "That email address is already associated with an account.", 409)
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Account email change could not be completed (user_id=%s).", principal.user_id)
        return _api_error("email_change_unavailable", "The account email could not be changed. Retry safely.", 503)
    finally:
        session.close()


@_idempotent_route("/auth/verify-email/resend", methods=["POST"])
@rate_limit(max_requests_per_minute=3, tokens_per_request=1, endpoint_name="auth_verify_email_resend")
def resend_verification_email():
    """Resend verification without revealing whether an account exists."""
    data = request.json or {}
    email = _normalize_registration_email(data.get("email"))
    tenant_id = "default"
    response = {
        "ok": True,
        "status": "accepted",
        "delivery_status": "FAILED",
        "cooldown_seconds": 0,
        "error_reason": "UNAVAILABLE",
        "provider": "none",
    }
    if not email:
        return jsonify(response), 202

    session = SessionLocal()
    try:
        accounts = (
            session.query(UserAccount)
            .filter_by(email=email)
            .with_for_update()
            .all()
        )
        account = accounts[0] if len(accounts) == 1 else None
        account_attributes = (account.attributes or {}) if account is not None else {}
        account_email_verified = bool(account_attributes.get("email_verified", False))
        if (
            account is None
            or account.status not in {"pending_verification", "active"}
            or account_email_verified
        ):
            session.commit()
            return jsonify({**response, "ok": True, "provider": "none"}), 202
        try:
            token = _create_email_verification_state(session, account)
        except OtpRateLimited as exc:
            session.rollback()
            error_code = "COOLDOWN_ACTIVE" if exc.reason == "resend_cooldown" else "RESEND_RATE_LIMITED"
            return jsonify({
                "error": error_code,
                "code": error_code,
                "retryAfterSeconds": exc.retry_after_seconds,
                "retry_after_seconds": exc.retry_after_seconds,
                "message": f"Please wait {exc.retry_after_seconds}s before requesting another verification code.",
            }), 429
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=account.tenant_id,
            recipient=email,
            purpose="email_verification",
            consumed_at=None,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            raise RuntimeError("Email verification challenge was not persisted.")
        _upsert_user_identity(session, account, email_verified=False)
        _registration_audit(session, account, "registration.verification_resent")
        session.commit()
        delivery_result = _deliver_verification_email(
            account.tenant_id, account.id, account.email, token, is_resend=True,
        )
        if not delivery_result.ok:
            return jsonify({
                "ok": True,
                "status": "RESENT",
                "delivery_status": "FAILED",
                "deliveryStatus": "FAILED",
                "provider": "none",
                "fallbackUsed": bool(getattr(delivery_result, "fallback_used", False)),
                "cooldown_seconds": 0,
                "cooldownSeconds": 0,
                "masked_email": _mask_email(account.email),
                "maskedEmail": _mask_email(account.email),
                "verification_session_id": challenge.id,
                "error_reason": delivery_result.error_reason or delivery_result.error_code or "EMAIL_DELIVERY_FAILED",
                "errorReason": delivery_result.error_reason or delivery_result.error_code or "EMAIL_DELIVERY_FAILED",
                "failureReason": delivery_result.error_reason or delivery_result.error_code or "EMAIL_DELIVERY_FAILED",
            }), 202
        if _allow_test_verification_tokens():
            response["verification_token"] = token
        return jsonify({
            "ok": True,
            "status": "RESENT",
            "delivery_status": "SENT",
            "deliveryStatus": "SENT",
            "provider": getattr(delivery_result, "provider", "unknown"),
            "fallbackUsed": bool(getattr(delivery_result, "fallback_used", False)),
            "masked_email": _mask_email(account.email),
            "maskedEmail": _mask_email(account.email),
            "verification_session_id": challenge.id,
            "cooldown_seconds": 60,
            "cooldownSeconds": 60,
            **({"verification_token": token} if _allow_test_verification_tokens() else {}),
        }), 202
    finally:
        session.close()


def _validated_post_otp_path(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return None
    if any(ord(character) < 32 for character in value):
        return None
    parsed = urlparse(value)
    if (
        parsed.scheme
        or parsed.netloc
        or parsed.fragment
        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
    ):
        return None
    sensitive_prefixes = (
        "/login", "/sign-in", "/register", "/signup", "/verify-email",
        "/forgot-password", "/reset-password", "/mfa",
        "/session-expired", "/reauthenticate",
    )
    if any(parsed.path == prefix or parsed.path.startswith(prefix + "/") for prefix in sensitive_prefixes):
        return None
    return parsed.path + (f"?{parsed.query}" if parsed.query else "")


def _session_step_up_challenge(
    session,
    account: UserAccount,
    *,
    next_path: Optional[str],
    allow_immediate_retry: bool = False,
) -> tuple[CommunicationOtpChallenge, str, str]:
    email_verified = bool((account.attributes or {}).get("email_verified", False))
    if not email_verified:
        code = _create_email_verification_state(session, account, next_path=next_path)
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=account.tenant_id,
            recipient=account.email or "",
            purpose="email_verification",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            raise RuntimeError("Email verification challenge was not persisted.")
        return challenge, code, "email_verification"

    challenge, code = issue_otp(
        session,
        tenant_id=account.tenant_id,
        recipient=account.email or "",
        purpose="session_step_up",
        ttl_seconds=300,
        ip_address=get_client_ip(request),
        context={
            "user_id": account.id,
            "next_path": next_path,
        },
        allow_immediate_retry=allow_immediate_retry,
    )
    return challenge, code, "session_step_up"


def _deliver_session_step_up(
    account: UserAccount,
    challenge: CommunicationOtpChallenge,
    code: str,
    purpose: str,
    *,
    is_resend: bool = False,
) -> bool:
    if purpose == "email_verification":
        return _deliver_verification_email(
            account.tenant_id,
            account.id,
            account.email,
            code,
            is_resend=is_resend,
        ).ok
    result = send_login_security_otp_email(
        to=account.email or "",
        code=code,
        ip_address=get_client_ip(request) or "unknown",
        device=request.headers.get("User-Agent", "Unknown device")[:160],
        user_id=account.id,
        otp_window_id=challenge.id,
        expires_in_minutes=5,
    )
    return bool(result.ok)


@_idempotent_route("/auth/session-step-up", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_session_step_up")
def request_session_step_up():
    """Issue a short-lived email OTP after an authenticated browser session expires."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    identifier = str(data.get("identifier") or "").strip()
    requested_tenant_id = str(data.get("tenant_id") or "").strip() or None
    next_path = _validated_post_otp_path(data.get("next"))
    generic_response = {
        "status": "accepted",
        "masked_email": None,
        "cooldown_seconds": 0,
        "delivery_status": "FAILED",
    }
    account = _resolve_local_user(identifier, requested_tenant_id)
    if account is None or not account.email or account.status not in {"active", "pending_verification"}:
        return jsonify(generic_response), 202
    tenant_id = account.tenant_id

    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=account.id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if (stored is None or stored.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT
                or stored.status not in {"active", "pending_verification"}):
            return jsonify(generic_response), 202
        try:
            challenge, code, purpose = _session_step_up_challenge(
                session,
                stored,
                next_path=next_path,
            )
        except OtpRateLimited as exc:
            session.rollback()
            purpose = "email_verification" if not bool((stored.attributes or {}).get("email_verified", False)) else "session_step_up"
            active_challenge = session.query(CommunicationOtpChallenge).filter_by(
                tenant_id=tenant_id,
                recipient=stored.email or "",
                purpose=purpose,
                consumed_at=None,
            ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
            if (
                exc.reason == "resend_cooldown"
                and active_challenge is not None
                and not (active_challenge.context_json or {}).get("delivery_failed")
                and not _is_expired(active_challenge.expires_at)
            ):
                return jsonify({
                    "status": "accepted",
                    "masked_email": _mask_email(stored.email),
                    "tenant_id": tenant_id,
                    "cooldown_seconds": exc.retry_after_seconds,
                    "delivery_status": "SENT",
                    "verification_session_id": active_challenge.id,
                }), 202
            return jsonify({
                "error": "COOLDOWN_ACTIVE" if exc.reason == "resend_cooldown" else "RESEND_RATE_LIMITED",
                "code": "COOLDOWN_ACTIVE" if exc.reason == "resend_cooldown" else "RESEND_RATE_LIMITED",
                "retryAfterSeconds": exc.retry_after_seconds,
                "retry_after_seconds": exc.retry_after_seconds,
                "message": f"Please wait {exc.retry_after_seconds}s before requesting another verification code.",
            }), 429
        session.commit()
        delivered = _deliver_session_step_up(stored, challenge, code, purpose)
        if not delivered:
            challenge.context_json = {**(challenge.context_json or {}), "delivery_failed": True}
            session.commit()
            return jsonify({
                "status": "accepted",
                "masked_email": _mask_email(stored.email),
                "tenant_id": tenant_id,
                "cooldown_seconds": 0,
                "delivery_status": "FAILED",
                "verification_session_id": challenge.id,
            }), 202
        return jsonify({
            "status": "accepted",
            "masked_email": _mask_email(stored.email),
            "tenant_id": tenant_id,
            "cooldown_seconds": 60,
            "delivery_status": "SENT",
            "verification_session_id": challenge.id,
        }), 202
    finally:
        session.close()


@_idempotent_route("/auth/session-step-up/resend", methods=["POST"])
@rate_limit(max_requests_per_minute=3, tokens_per_request=1, endpoint_name="auth_session_step_up_resend")
def resend_session_step_up():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    identifier = str(data.get("identifier") or "").strip()
    tenant_id = str(data.get("tenant_id") or "default").strip() or "default"
    generic_response = {
        "status": "accepted",
        "masked_email": None,
        "cooldown_seconds": 60,
        "delivery_status": "SENT",
    }
    account = _resolve_local_user(identifier, tenant_id)
    if account is None or not account.email or account.status not in {"active", "pending_verification"}:
        return jsonify(generic_response), 202

    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=account.id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if (stored is None or stored.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT
                or stored.status not in {"active", "pending_verification"}):
            return jsonify(generic_response), 202
        purpose = "email_verification" if not bool((stored.attributes or {}).get("email_verified", False)) else "session_step_up"
        latest = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=stored.email or "",
            purpose=purpose,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        allow_retry = bool(latest and (latest.context_json or {}).get("delivery_failed"))
        preserved_next_path = _validated_post_otp_path((latest.context_json or {}).get("next_path")) if latest else None
        try:
            challenge, code, purpose = _session_step_up_challenge(
                session,
                stored,
                next_path=preserved_next_path,
                allow_immediate_retry=allow_retry,
            )
        except OtpRateLimited as exc:
            session.rollback()
            return jsonify({
                "error": "COOLDOWN_ACTIVE",
                "code": "COOLDOWN_ACTIVE",
                "retryAfterSeconds": exc.retry_after_seconds,
                "retry_after_seconds": exc.retry_after_seconds,
                "message": f"Please wait {exc.retry_after_seconds}s before requesting another verification code.",
            }), 429
        session.commit()
        delivered = _deliver_session_step_up(stored, challenge, code, purpose, is_resend=True)
        if not delivered:
            challenge.context_json = {**(challenge.context_json or {}), "delivery_failed": True}
            session.commit()
            return jsonify({
                "status": "accepted",
                "masked_email": _mask_email(stored.email),
                "tenant_id": tenant_id,
                "cooldown_seconds": 0,
                "delivery_status": "FAILED",
                "verification_session_id": challenge.id,
            }), 202
        return jsonify({
            "status": "accepted",
            "masked_email": _mask_email(stored.email),
            "tenant_id": tenant_id,
            "cooldown_seconds": 60,
            "delivery_status": "SENT",
            "verification_session_id": challenge.id,
        }), 202
    finally:
        session.close()


@_idempotent_route("/auth/session-step-up/verify", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_session_step_up_verify")
def verify_session_step_up():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    identifier = str(data.get("identifier") or "").strip()
    tenant_id = str(data.get("tenant_id") or "default").strip() or "default"
    code = str(data.get("code") or "").strip()
    verification_session_id = str(
        data.get("verification_session_id") or data.get("verificationSessionId") or ""
    ).strip()
    if not re.fullmatch(r"\d{6}", code):
        return _api_error("OTP_INVALID", "Enter the 6-digit verification code.", 400, {"remaining_attempts": 5})
    account = _resolve_local_user(identifier, tenant_id)
    if account is None:
        return _api_error("OTP_INVALID", "The verification code is incorrect or has expired.", 400, {"remaining_attempts": 0})

    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=account.id,
            tenant_id=tenant_id,
        ).with_for_update().one_or_none()
        if stored is None or stored.tenant_id == FIRST_PLATFORM_OPERATOR_TENANT:
            return _api_error("OTP_INVALID", "The verification code is incorrect or has expired.", 400, {"remaining_attempts": 0})
        purpose = "email_verification" if not bool((stored.attributes or {}).get("email_verified", False)) else "session_step_up"
        allowed_statuses = {"pending_verification", "active"} if purpose == "email_verification" else {"active"}
        if stored.status not in allowed_statuses:
            return _api_error(
                "account_unavailable",
                "This account cannot complete sign-in or verification. Contact support for assistance.",
                403,
            )
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=stored.email or "",
            purpose=purpose,
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            return _api_error("OTP_EXPIRED", "Request a new verification code to continue.", 400)
        if verification_session_id and not hmac.compare_digest(challenge.id, verification_session_id):
            return _api_error("OTP_INVALID", "The verification session is no longer active. Request a new code.", 400)
        challenge_context = dict(challenge.context_json or {})

        now = _now_utc()
        expires_at = challenge.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now or challenge.consumed_at:
            return _api_error("OTP_EXPIRED", "This verification code has expired. Request a new one to continue.", 400)
        if challenge.attempts >= challenge.max_attempts:
            return _api_error("OTP_MAX_ATTEMPTS", "Too many incorrect attempts. Request a new verification code to continue.", 423)

        attempts_before_verification = challenge.attempts
        if not verify_otp(session, challenge, code):
            remaining = max(0, challenge.max_attempts - challenge.attempts)
            session.commit()
            if remaining == 0 and attempts_before_verification < challenge.max_attempts:
                _send_excess_otp_attempt_alert(
                    stored.id,
                    stored.email,
                    challenge.id,
                    purpose.replace("_", " "),
                )
            return _api_error(
                "OTP_MAX_ATTEMPTS" if remaining == 0 else "OTP_INVALID",
                "Too many incorrect attempts. Request a new verification code to continue."
                if remaining == 0 else "The verification code is incorrect.",
                423 if remaining == 0 else 400,
                {"remaining_attempts": remaining},
            )

        profile: Dict[str, Optional[str]] = {}
        if purpose == "email_verification":
            pending_registration = challenge_context.get("pending_registration")
            try:
                profile = _apply_pending_registration_update(
                    session,
                    stored,
                    pending_registration if isinstance(pending_registration, dict) else None,
                )
            except ValueError as exc:
                session.rollback()
                if str(exc) == "username_already_exists":
                    return _api_error("username_already_exists", "That username is already in use. Choose another username.", 409)
                logger.error("Pending registration data could not be applied for user_id=%s", stored.id)
                return _api_error(
                    "registration_update_invalid",
                    "The pending registration could not be applied. Please restart registration.",
                    409,
                )
        attrs = dict(stored.attributes or {})
        if purpose == "email_verification":
            attrs["email_verified"] = True
            attrs["email_verified_at"] = now.isoformat()
            stored.attributes = attrs
            if stored.status == "pending_verification":
                stored.status = "active"
            _upsert_user_identity(
                session,
                stored,
                email_verified=True,
                email_verified_at=now,
                **profile,
            )
            for old_challenge in session.query(CommunicationOtpChallenge).filter_by(
                tenant_id=tenant_id,
                recipient=stored.email or "",
                purpose="email_verification",
            ).all():
                old_challenge.consumed_at = old_challenge.consumed_at or now
                old_challenge.code_hash = ""
                old_challenge.context_json = {
                    "user_id": stored.id,
                    "delivery_status": "CONSUMED",
                }
        session.commit()
        if purpose == "email_verification":
            _send_welcome_email_once(stored)

        access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
            stored,
            device_id=data.get("device_id"),
            user_agent=request.headers.get("User-Agent"),
            ip_address=get_client_ip(request),
        )
        _create_session_record(
            stored,
            session_id,
            data.get("device_id"),
            request.headers.get("User-Agent"),
            get_client_ip(request),
            authentication_method="session_step_up",
            mfa_verified=True,
        )
        if purpose == "session_step_up":
            _send_login_detected_alert(stored, session_id)
        attrs = dict(stored.attributes or {})
        onboarding_completed = bool(attrs.get("onboarding_completed", False))
        challenged_next = challenge_context.get("next_path")
        requested_next = _validated_post_otp_path(challenged_next) or _validated_post_otp_path(data.get("next"))
        fallback = "/dashboard" if onboarding_completed else "/onboarding"
        redirect_to = (requested_next if onboarding_completed else "/onboarding") or fallback
        return jsonify({
            "status": "VERIFIED",
            "redirectTo": redirect_to,
            "email_verified": bool(attrs.get("email_verified", False)),
            "onboarding_completed": onboarding_completed,
            "user_id": stored.id,
            "username": stored.username,
            "email": stored.email,
            "tenant_id": stored.tenant_id,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "session_id": session_id,
            "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
        }), 200
    finally:
        session.close()


@_idempotent_route("/auth/forgot-password", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_forgot_password")
def forgot_password():
    """Issue a single-use, hashed reset link without revealing account existence."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request", "message": "A valid email address is required."}), 400
    email = _normalize_registration_email(data.get("email"))
    if not email:
        return jsonify({"error": "invalid_request", "message": "A valid email address is required."}), 400

    correlation_id = _password_recovery_correlation_id()
    logger.info(
        "Password recovery request received (correlation_id=%s).",
        correlation_id,
    )
    now = _now_utc()
    reset_id = ""
    reset_url = ""
    admin_reset = False
    recipient = ""
    tenant_id = ""
    user_id = ""
    token_generation_outcome = "not_issued"
    token_generation_reason = "account_not_eligible"
    session = SessionLocal()
    try:
        request_allowed = _password_reset_request_allowed(session, email, now)
        if request_allowed:
            accounts = session.query(UserAccount).filter(
                UserAccount.email == email,
            ).with_for_update().limit(2).all()
            if len(accounts) == 1:
                account = accounts[0]
                if _account_allows_password_recovery(account):
                    # Select the portal from the persisted role, never caller-supplied origins.
                    admin_reset = AuthRBAC.has_role(account, "super-admin")
                    reset_token = secrets.token_urlsafe(32)
                    try:
                        reset_url = (
                            admin_password_reset_url(reset_token) if admin_reset
                            else app_url("/reset-password", query={"token": reset_token})
                        )
                    except ValueError:
                        token_generation_reason = "recovery_portal_not_configured"
                    if reset_url:
                        user_id = account.id
                        tenant_id = account.tenant_id
                        recipient = (account.email or "").strip().lower()
                        session.query(PasswordResetState).filter_by(
                            user_id=user_id,
                            tenant_id=tenant_id,
                            status="PENDING",
                        ).update(
                            {PasswordResetState.status: "REVOKED"},
                            synchronize_session=False,
                        )
                        reset_id = f"reset_{uuid.uuid4().hex}"
                        token_generation_outcome = "generated"
                        token_generation_reason = "eligible_account"
                        session.add(PasswordResetState(
                            reset_id=reset_id,
                            user_id=user_id,
                            tenant_id=tenant_id,
                            token_hash=hashlib.sha256(reset_token.encode("utf-8")).hexdigest(),
                            status="PENDING",
                            requested_at=now,
                            expires_at=now + timedelta(minutes=15),
                            consumed_at=None,
                            attempts=0,
                        ))
                else:
                    token_generation_reason = "account_not_recoverable"
        else:
            token_generation_reason = "request_rate_limited"
        session.commit()
    finally:
        session.close()

    if reset_url:
        logger.info(
            "Password reset token generation outcome (correlation_id=%s, user_id=%s, outcome=%s).",
            correlation_id,
            user_id,
            token_generation_outcome,
        )
        _deliver_password_reset_link(
            tenant_id,
            user_id,
            recipient,
            reset_id,
            reset_url,
            correlation_id=correlation_id,
            admin=admin_reset,
        )
    else:
        logger.info(
            "Password reset token generation outcome (correlation_id=%s, outcome=%s, reason=%s).",
            correlation_id,
            token_generation_outcome,
            token_generation_reason,
        )

    response = jsonify({"status": "accepted"})
    response.headers["Cache-Control"] = "no-store"
    return response, 202


@_idempotent_route("/auth/reset-password", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_reset_password_link")
def reset_password_link_confirm():
    """Atomically consume a reset link, rotate the password, and revoke sessions."""
    data = request.get_json(silent=True)
    token = data.get("token") if isinstance(data, dict) else None
    new_password = data.get("new_password") if isinstance(data, dict) else None
    if not isinstance(token, str) or not token or len(token) > 256 or not isinstance(new_password, str):
        return jsonify({"error": "invalid_request", "message": "A reset token and new password are required."}), 400
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return jsonify({"error": "weak_password", "message": policy_error}), 400

    correlation_id = _password_recovery_correlation_id()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = _now_utc()
    invalid_token_response = (
        jsonify({
            "error": "invalid_reset_token",
            "message": "The password reset link is invalid or has expired. Request a new one to continue.",
        }),
        400,
    )
    session_ids: list[str] = []
    account_email = ""
    account_id = ""
    account_tenant_id = ""
    reset_id = ""
    session = SessionLocal()
    try:
        reset_state = session.query(PasswordResetState).filter_by(
            token_hash=token_hash,
        ).with_for_update().first()
        if (
            reset_state is None
            or reset_state.status != "PENDING"
            or reset_state.consumed_at is not None
        ):
            logger.info(
                "Password reset link validation outcome (correlation_id=%s, outcome=invalid_or_expired).",
                correlation_id,
            )
            return invalid_token_response
        if _is_expired(reset_state.expires_at):
            reset_state.status = "EXPIRED"
            session.commit()
            logger.info(
                "Password reset link validation outcome (correlation_id=%s, outcome=expired).",
                correlation_id,
            )
            return invalid_token_response

        account = session.query(UserAccount).filter_by(
            id=reset_state.user_id,
            tenant_id=reset_state.tenant_id,
        ).with_for_update().first()
        if account is None:
            logger.info(
                "Password reset link validation outcome (correlation_id=%s, outcome=account_unavailable).",
                correlation_id,
            )
            return invalid_token_response
        if not _account_allows_password_recovery(account):
            reset_state.status = "REVOKED"
            reset_state.consumed_at = now
            session.commit()
            logger.info(
                "Password reset link validation outcome (correlation_id=%s, outcome=account_not_recoverable).",
                correlation_id,
            )
            return invalid_token_response

        was_locked = account.status == "locked"
        was_suspended_for_security_recovery = (
            account.status == "suspended"
            and (account.attributes or {}).get("security_recovery_required") is True
        )
        if was_locked:
            try:
                _reset_account_login_throttle(account.tenant_id, account.id)
            except RuntimeError:
                session.rollback()
                return jsonify({
                    "error": "rate_limiter_unavailable",
                    "message": "Account recovery is temporarily unavailable.",
                    "retry_after": 1,
                }), 503
        try:
            _rotate_password_credential(session, account, new_password, "password reset")
        except ValueError as exc:
            session.rollback()
            if str(exc) == "password_reuse":
                return jsonify({"error": "password_reuse", "message": "The new password was recently used."}), 400
            raise

        reset_state.status = "USED"
        reset_state.consumed_at = now
        if was_locked:
            _clear_login_failures(account)
            account.status = "active"
        attrs = dict(account.attributes or {})
        attrs["password_updated_at"] = now.isoformat()
        if was_suspended_for_security_recovery:
            attrs.pop("security_recovery_required", None)
        account.attributes = attrs
        account.authorization_version = int(account.authorization_version or 0) + 1
        _upsert_user_identity(
            session,
            account,
            email_verified=bool(attrs.get("email_verified", False)),
        )
        session_ids = [
            row.id for row in session.query(UserSession.id).filter(
                UserSession.user_id == account.id,
                UserSession.tenant_id == account.tenant_id,
                UserSession.active.is_(True),
            ).all()
        ]
        if session_ids:
            session.query(UserSession).filter(UserSession.id.in_(session_ids)).update({
                UserSession.active: False,
                UserSession.revoked_at: now,
            }, synchronize_session=False)
        reset_id = reset_state.reset_id
        account_id = account.id
        account_email = (account.email or "").strip().lower()
        account_tenant_id = account.tenant_id
        session.add(ActionAuditEntry(
            tenant_id=account_tenant_id,
            actor=account_id,
            actor_id=account_id,
            actor_type="user",
            action="PASSWORD_RESET_COMPLETED",
            category="security",
            outcome="success",
            resource_type="user_identity",
            resource_id=account_id,
            details={
                "method": "email_reset_link",
                "security_recovery": was_suspended_for_security_recovery,
            },
            idempotency_key=f"password-reset-completed:{reset_id}",
            created_at=now,
        ))
        session.commit()
    finally:
        session.close()

    for session_id in session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason="password reset")
        except AuthenticationUnavailable:
            logger.exception(
                "Refresh-token revocation failed after session invalidation (session_id=%s).",
                session_id,
            )
    _send_password_changed_alert(account_id, account_tenant_id, account_email, reset_id)
    if was_suspended_for_security_recovery:
        _authentication_audit(
            account_tenant_id,
            "password.reset.security_recovery_completed",
            "success",
            user_id=account_id,
            reason="verified_email_password_reset",
        )
    logger.info(
        "Password reset completed (correlation_id=%s, user_id=%s, reset_id=%s, session_count=%s).",
        correlation_id,
        account_id,
        reset_id,
        len(session_ids),
    )
    response = jsonify({"status": "success", "message": "Password reset successful."})
    response.headers["Cache-Control"] = "no-store"
    return response, 200


@_idempotent_route("/auth/password-reset/request", methods=["POST"])
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="auth_password_reset_request")
def password_reset_request():
    """Issue a five-minute password-reset OTP for a known local user email."""
    data = request.json or {}
    email = _normalize_registration_email(data.get("email"))
    tenant_id = str(data.get("tenant_id") or "default").strip() or "default"
    if not email:
        return jsonify({"error": "invalid_request", "message": "email is required."}), 400

    user_record = _get_user_account_by_email(email, tenant_id)
    if user_record is None:
        _authentication_audit(tenant_id, "password.reset.requested", "success", identifier=email, reason="unknown_account_generic_response")
        return jsonify({"status": "accepted"}), 200

    session = SessionLocal()
    try:
        stored = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if stored is None or not _account_allows_password_recovery(stored):
            _authentication_audit(
                tenant_id,
                "password.reset.requested",
                "success",
                user_id=user_record.id,
                identifier=email,
                reason="account_not_recoverable_generic_response",
            )
            return jsonify({"status": "accepted"}), 200
        latest = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="password_reset",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        allow_immediate_retry = bool(
            latest is not None and (latest.context_json or {}).get("delivery_failed")
        )
        try:
            challenge, token = issue_otp(
                session,
                tenant_id=tenant_id,
                recipient=email,
                purpose="password_reset",
                ttl_seconds=300,
                ip_address=get_client_ip(request),
                context={"user_id": stored.id},
                allow_immediate_retry=allow_immediate_retry,
            )
        except OtpRateLimited as exc:
            session.rollback()
            error_code = "COOLDOWN_ACTIVE" if exc.reason == "resend_cooldown" else "RESEND_RATE_LIMITED"
            return jsonify({
                "error": error_code,
                "code": error_code,
                "retryAfterSeconds": exc.retry_after_seconds,
                "retry_after_seconds": exc.retry_after_seconds,
                "message": f"Please wait {exc.retry_after_seconds}s before requesting another password reset code.",
            }), 429
        session.commit()
        _authentication_audit(
            tenant_id,
            "password.reset.requested",
            "success",
            user_id=stored.id,
            identifier=email,
            reason="reset_otp_created",
        )
        _deliver_password_reset_email(tenant_id, stored.id, stored.email, token, challenge.id)
    finally:
        session.close()

    response = {"status": "accepted"}
    if _allow_test_verification_tokens():
        response["reset_token"] = token
    return jsonify(response), 200


@_idempotent_route("/auth/password-reset/confirm", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_password_reset_confirm")
def password_reset_confirm():
    """Use a valid reset OTP to rotate the user's password."""
    data = request.json or {}
    email = _normalize_registration_email(data.get("email"))
    tenant_id = str(data.get("tenant_id") or "default").strip() or "default"
    token = str(data.get("token") or "").strip()
    new_password = data.get("new_password")

    if not email or not token or not isinstance(new_password, str):
        return jsonify({"error": "invalid_request", "message": "email, token, and new_password are required."}), 400
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return jsonify({"error": "weak_password", "message": policy_error}), 400

    user_record = _get_user_account_by_email(email, tenant_id)
    if user_record is None:
        _authentication_audit(tenant_id, "password.reset.failed", "failure", identifier=email, reason="unknown_account")
        return jsonify({"error": "invalid_reset_token", "message": "The reset token is invalid or expired."}), 400
    if not _account_allows_password_recovery(user_record):
        with SessionLocal() as invalidation_session:
            stored = invalidation_session.query(UserAccount).filter_by(
                id=user_record.id,
                tenant_id=tenant_id,
            ).with_for_update().one_or_none()
            if stored is not None and not _account_allows_password_recovery(stored):
                _invalidate_account_recovery_challenges(
                    invalidation_session,
                    stored,
                    _now_utc(),
                )
                invalidation_session.commit()
        _authentication_audit(
            tenant_id,
            "password.reset.failed",
            "denied",
            user_id=user_record.id,
            identifier=email,
            reason="account_not_recoverable",
        )
        return jsonify({
            "error": "account_not_recoverable",
            "message": "This account cannot be recovered through password reset. Contact support for assistance.",
        }), 403

    reset_challenge_id = ""
    with SessionLocal() as lookup_session:
        challenge = lookup_session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="password_reset",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        if challenge is None:
            _authentication_audit(tenant_id, "password.reset.failed", "failure", user_id=user_record.id, identifier=email, reason="no_pending_reset")
            return jsonify({"error": "OTP_EXPIRED", "code": "OTP_EXPIRED", "message": "Request a new password reset code."}), 400
        if _is_expired(challenge.expires_at) or challenge.consumed_at:
            _authentication_audit(tenant_id, "password.reset.failed", "failure", user_id=user_record.id, identifier=email, reason="expired_reset_token")
            return jsonify({"error": "OTP_EXPIRED", "code": "OTP_EXPIRED", "message": "This password reset code has expired. Request a new one."}), 400
        if challenge.attempts >= challenge.max_attempts:
            return jsonify({
                "error": "OTP_MAX_ATTEMPTS",
                "code": "OTP_MAX_ATTEMPTS",
                "message": "Too many incorrect attempts. Request a new password reset code.",
            }), 423
        reset_challenge_id = challenge.id
        if not verify_otp(lookup_session, challenge, token, now=_now_utc()):
            remaining = max(0, challenge.max_attempts - challenge.attempts)
            lookup_session.commit()
            _authentication_audit(tenant_id, "password.reset.failed", "failure", user_id=user_record.id, identifier=email, reason="invalid_reset_token")
            if remaining == 0:
                _send_excess_otp_attempt_alert(
                    user_record.id,
                    email,
                    challenge.id,
                    "password reset",
                )
            return jsonify({
                "error": "OTP_MAX_ATTEMPTS" if remaining == 0 else "OTP_INVALID",
                "code": "OTP_MAX_ATTEMPTS" if remaining == 0 else "OTP_INVALID",
                "remaining_attempts": remaining,
                "message": "Too many incorrect attempts. Request a new password reset code."
                if remaining == 0 else f"Incorrect code. Please check the 6 digits and try again ({remaining} attempts left).",
            }), 423 if remaining == 0 else 400
        lookup_session.commit()

    session = SessionLocal()
    was_locked = False
    was_suspended_for_security_recovery = False
    active_session_ids: list[str] = []
    try:
        stored = session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=tenant_id,
        ).with_for_update().one_or_none()
        if stored is None:
            session.rollback()
            return jsonify({
                "error": "account_not_recoverable",
                "message": "This account cannot be recovered through password reset. Contact support for assistance.",
            }), 403
        if not _account_allows_password_recovery(stored):
            _invalidate_account_recovery_challenges(session, stored, _now_utc())
            session.commit()
            return jsonify({
                "error": "account_not_recoverable",
                "message": "This account cannot be recovered through password reset. Contact support for assistance.",
            }), 403

        was_locked = stored.status == "locked"
        was_suspended_for_security_recovery = (
            stored.status == "suspended"
            and (stored.attributes or {}).get("security_recovery_required") is True
        )
        try:
            _reset_account_login_throttle(tenant_id, stored.id)
        except RuntimeError:
            session.rollback()
            return jsonify({
                "error": "rate_limiter_unavailable",
                "message": "Account recovery is temporarily unavailable.",
                "retry_after": 1,
            }), 503

        attrs = dict(stored.attributes or {})
        _clear_login_failures(stored)
        attrs = dict(stored.attributes or {})
        attrs["password_expires_at"] = (
            _now_utc() + timedelta(days=int(os.getenv("PESAGUARD_PASSWORD_EXPIRY_DAYS", "90")))
        ).isoformat()
        if was_suspended_for_security_recovery:
            attrs.pop("security_recovery_required", None)
        stored.attributes = attrs
        if was_locked:
            stored.status = "active"
        stored.authorization_version = int(stored.authorization_version or 0) + 1
        try:
            _rotate_password_credential(session, stored, new_password, "password reset")
        except ValueError as exc:
            session.rollback()
            if str(exc) == "password_reuse":
                return jsonify({"error": "password_reuse", "message": "The new password was recently used."}), 400
            raise
        _upsert_user_identity(
            session,
            stored,
            email_verified=bool(attrs.get("email_verified", False)),
        )
        active_session_ids = [
            row.id for row in session.query(UserSession.id).filter(
                UserSession.user_id == stored.id,
                UserSession.tenant_id == tenant_id,
                UserSession.active.is_(True),
            ).all()
        ]
        if active_session_ids:
            session.query(UserSession).filter(UserSession.id.in_(active_session_ids)).update({
                UserSession.active: False,
                UserSession.state: "REVOKED",
                UserSession.revoked_at: _now_utc(),
            }, synchronize_session=False)
        session.commit()
    finally:
        session.close()
    for session_id in active_session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason="password reset")
        except AuthenticationUnavailable:
            logger.exception("Failed to revoke refresh tokens for reset session %s", session_id)
            raise

    _send_password_changed_alert(user_record.id, tenant_id, user_record.email, reset_challenge_id)
    _authentication_audit(tenant_id, "password.reset.completed", "success", user_id=user_record.id, identifier=email, reason="credential_rotated")
    if was_locked:
        _authentication_audit(
            tenant_id,
            "password.reset.account_recovered",
            "success",
            user_id=user_record.id,
            identifier=email,
            reason="verified_password_reset",
        )
    if was_suspended_for_security_recovery:
        _authentication_audit(
            tenant_id,
            "password.reset.security_recovery_completed",
            "success",
            user_id=user_record.id,
            identifier=email,
            reason="verified_email_password_reset",
        )
    return jsonify({"status": "success", "message": "Password reset successful."}), 200


@_idempotent_route("/auth/password/change", methods=["POST"])
@require_auth()
def change_password():
    """Change the current user's password after verifying the existing credential."""
    current_user = get_current_user()
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password")
    new_password = data.get("new_password")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        return _api_error("invalid_request", "current_password and new_password are required.", 400)
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return _api_error("weak_password", policy_error, 400)

    with SessionLocal() as lookup_session:
        account = lookup_session.query(UserAccount).filter_by(id=current_user.user_id, tenant_id=current_user.tenant_id).first()
        if account is None:
            return _api_error("invalid_credentials", "Invalid current password.", 401)
        valid, _ = _password_matches(account, current_password)
        if not valid:
            _authentication_audit(current_user.tenant_id, "password.change.failed", "failure", user_id=current_user.user_id, reason="invalid_current_password")
            return _api_error("invalid_credentials", "Invalid current password.", 401)

    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).with_for_update().first()
        if account is None:
            return _api_error("resource_not_found", "User account not found.", 404)
        if account.status != "active":
            return _api_error("account_unavailable", "This account cannot change its password right now.", 403)
        current_password_valid, _ = _password_matches(account, current_password)
        if not current_password_valid:
            return _api_error("invalid_credentials", "Invalid current password.", 401)
        try:
            _rotate_password_credential(session, account, new_password, "user password change")
        except ValueError as exc:
            session.rollback()
            if str(exc) == "password_reuse":
                return _api_error("password_reuse", "The new password was recently used.", 400)
            raise
        try:
            _reset_account_login_throttle(current_user.tenant_id, account.id)
        except RuntimeError:
            session.rollback()
            return _api_error("rate_limiter_unavailable", "Password change is temporarily unavailable.", 503)
        _clear_login_failures(account)
        attrs = dict(account.attributes or {})
        account.authorization_version += 1
        _upsert_user_identity(session, account, email_verified=bool(attrs.get("email_verified", False)))
        session.commit()
    finally:
        session.close()
    _send_password_changed_alert(
        current_user.user_id,
        current_user.tenant_id,
        account.email,
        f"user-password-change-{uuid.uuid4().hex}",
    )
    _revoke_user_sessions(current_user.user_id, current_user.tenant_id, "password changed")
    _authentication_audit(current_user.tenant_id, "password.change.succeeded", "success", user_id=current_user.user_id, reason="user_initiated")
    return _api_success({"status": "password_changed", "reauthentication_required": True}, 200)


@_idempotent_route("/auth/admin/users/<user_id>/password-reset", methods=["POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def admin_password_reset(user_id: str):
    """Reset a tenant user's password through an authorized administrative action."""
    current_user = get_current_user()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    reason = _validated_recovery_reason(data)
    if reason is None:
        return _api_error("reason_required", "Provide a reason between 8 and 512 characters.", 400)
    new_password = data.get("new_password")
    if not isinstance(new_password, str):
        return _api_error("invalid_request", "new_password is required.", 400)
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return _api_error("weak_password", policy_error, 400)

    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=current_user.tenant_id,
        ).with_for_update().first()
        if account is None:
            return _api_error("resource_not_found", "User account not found for this tenant.", 404)
        if not _account_allows_password_recovery(account):
            return _api_error("account_not_recoverable", "This account cannot be recovered through an administrator password reset.", 409)
        try:
            _rotate_password_credential(session, account, new_password, "administrator password reset")
        except ValueError as exc:
            session.rollback()
            if str(exc) == "password_reuse":
                return _api_error("password_reuse", "The new password was recently used.", 400)
            raise
        try:
            _reset_account_login_throttle(current_user.tenant_id, account.id)
        except RuntimeError:
            session.rollback()
            return _api_error("rate_limiter_unavailable", "Account recovery is temporarily unavailable.", 503)
        _clear_login_failures(account)
        attrs = dict(account.attributes or {})
        if account.status == "suspended" and attrs.get("security_recovery_required") is True:
            attrs.pop("security_recovery_required", None)
            account.attributes = attrs
        if account.status == "locked":
            account.status = "active"
        account.authorization_version += 1
        _upsert_user_identity(session, account, email_verified=bool(attrs.get("email_verified", False)))
        session.commit()
    finally:
        session.close()
    _send_password_changed_alert(
        user_id,
        current_user.tenant_id,
        account.email,
        f"administrator-password-reset-{uuid.uuid4().hex}",
    )
    _revoke_user_sessions(user_id, current_user.tenant_id, "administrator password reset")
    _authentication_audit(current_user.tenant_id, "password.admin_reset", "success", user_id=user_id, actor_id=current_user.user_id, reason=reason)
    return _api_success({
        "status": "password_reset",
        "user_id": user_id,
        "account_status": account.status,
        "reauthentication_required": True,
    }, 200)


@_idempotent_route("/auth/admin/users/<user_id>/emergency-credential-rotation", methods=["POST"])
@require_auth("manage:security")
@require_privileged_operation_mfa
def emergency_credential_rotation(user_id: str):
    """Immediately rotate a credential and revoke every active session for the user."""
    current_user = get_current_user()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    reason = _validated_recovery_reason(data)
    if reason is None:
        return _api_error("reason_required", "Provide a reason between 8 and 512 characters.", 400)
    new_password = data.get("new_password")
    if not isinstance(new_password, str):
        return _api_error("invalid_request", "new_password is required for emergency rotation.", 400)
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return _api_error("weak_password", policy_error, 400)
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=current_user.tenant_id,
        ).with_for_update().first()
        if account is None:
            return _api_error("resource_not_found", "User account not found for this tenant.", 404)
        if not _account_allows_password_recovery(account):
            return _api_error("account_not_recoverable", "This account cannot be recovered through emergency credential rotation.", 409)
        try:
            _rotate_password_credential(session, account, new_password, "emergency credential rotation")
        except ValueError as exc:
            session.rollback()
            if str(exc) == "password_reuse":
                return _api_error("password_reuse", "The new password was recently used.", 400)
            raise
        try:
            _reset_account_login_throttle(current_user.tenant_id, account.id)
        except RuntimeError:
            session.rollback()
            return _api_error("rate_limiter_unavailable", "Credential recovery is temporarily unavailable.", 503)
        if account.status == "locked":
            account.status = "active"
        account.authorization_version += 1
        _clear_login_failures(account)
        attrs = dict(account.attributes or {})
        if account.status == "suspended" and attrs.get("security_recovery_required") is True:
            attrs.pop("security_recovery_required", None)
            account.attributes = attrs
        _upsert_user_identity(session, account, email_verified=bool(attrs.get("email_verified", False)))
        session.commit()
    finally:
        session.close()
    _send_password_changed_alert(
        user_id,
        current_user.tenant_id,
        account.email,
        f"emergency-password-rotation-{uuid.uuid4().hex}",
    )
    _revoke_user_sessions(user_id, current_user.tenant_id, "emergency credential rotation")
    _authentication_audit(current_user.tenant_id, "password.emergency_rotation", "success", user_id=user_id, actor_id=current_user.user_id, reason=reason)
    return _api_success({
        "status": "emergency_rotation_complete",
        "user_id": user_id,
        "account_status": account.status,
        "reauthentication_required": True,
    }, 200)


@_idempotent_route("/auth/verify", methods=["GET"])
@require_auth()
def verify_token():
    """Verify current authentication token state and permissions."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "not_authenticated", "message": "Authentication context missing."}), 401

    return jsonify({
        "user_id": user.user_id,
        "username": user.username,
        "tenant_id": user.tenant_id,
        "roles": user.roles,
        "permissions": user.permissions,
    }), 200


@_idempotent_route("/auth/revoke", methods=["POST"])
@require_auth("manage:users")
def revoke_token():
    """Revoke an active authentication token."""
    payload = request.json or {}
    token = payload.get("token")
    if not token:
        return jsonify({"error": "missing_token", "message": "Token parameter is required."}), 400

    AuthRBAC.revoke_token(token)
    return _api_success({"status": "revoked"}, 200)


@_idempotent_route("/auth/revoke/user", methods=["POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def revoke_user_access_route():
    """Revoke every active access path belonging to a user."""
    payload = request.json or {}
    caller = get_current_user()
    user_id = payload.get("user_id")
    tenant_id = str(payload.get("tenant_id") or caller.tenant_id)
    if not user_id:
        return _api_error("invalid_request", "user_id is required.", 400)
    if not AuthRBAC.check_tenant_access(caller, tenant_id):
        return _api_error("tenant_access_denied", "Access to this tenant scope is forbidden.", 403)
    if tenant_id != caller.tenant_id and not AuthRBAC.has_verified_mfa_session(caller):
        return _api_error("admin_mfa_required", "A verified multi-factor administrator session is required.", 403)
    AuthRBAC.revoke_user_access(str(user_id), tenant_id, reason=payload.get("reason") or "user revocation")
    return _api_success({"status": "user_revoked", "user_id": str(user_id), "tenant_id": tenant_id}, 200)


@_idempotent_route("/auth/revoke/device", methods=["POST"])
@require_auth()
def revoke_device_access_route():
    """Revoke all active sessions for a device and invalidate associated refresh tokens."""
    payload = request.json or {}
    device_id = payload.get("device_id")
    tenant_id = payload.get("tenant_id") or get_current_user().tenant_id
    current_user = get_current_user()
    if not device_id:
        return _api_error("invalid_request", "device_id is required.", 400)
    if str(tenant_id) != current_user.tenant_id and not AuthRBAC.check_permission(current_user, "manage:all_tenants"):
        return _api_error("tenant_access_denied", "You cannot revoke devices outside your tenant.", 403)

    session = SessionLocal()
    try:
        query = session.query(DeviceIdentity).filter_by(tenant_id=str(tenant_id), device_id=str(device_id))
        if "manage:users" not in current_user.permissions:
            query = query.filter_by(user_id=current_user.user_id)
        device = query.first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        device.trusted = False
        device.revoked_at = _now_utc()
        device.fcm_token_encrypted = None
        device.fcm_token_updated_at = None
        session.query(UserSession).filter_by(
            tenant_id=device.tenant_id,
            user_id=device.user_id,
            device_id=device.device_id,
            active=True,
        ).update({
            UserSession.active: False,
            UserSession.state: "REVOKED",
            UserSession.revoked_at: _now_utc(),
        }, synchronize_session=False)
        session.commit()
        session_ids = [row.id for row in session.query(UserSession.id).filter_by(
            tenant_id=device.tenant_id,
            user_id=device.user_id,
            device_id=device.device_id,
        ).all()]
        device_owner = device.user_id
    finally:
        session.close()
    for session_id in session_ids:
        AuthRBAC.revoke_session_tokens(session_id, reason=payload.get("reason") or "device revocation")
    return _api_success({"status": "device_revoked", "device_id": str(device_id), "tenant_id": str(tenant_id), "user_id": device_owner}, 200)


@_idempotent_route("/auth/revoke/refresh", methods=["POST"])
@require_auth()
def revoke_refresh_token_route():
    """Revoke a refresh token or the entire refresh-token family for compromise detection."""
    payload = request.json or {}
    token = payload.get("refresh_token") or payload.get("token")
    if not token:
        return _api_error("invalid_request", "refresh_token is required.", 400)
    AuthRBAC.revoke_refresh_token(str(token), reason=payload.get("reason") or "refresh token revoked")
    return _api_success({"status": "refresh_revoked"}, 200)


@_idempotent_route("/auth/security/global-revoke", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def emergency_global_revocation_route():
    """Emergency global invalidation of active sessions and trusted credentials."""
    payload = request.json or {}
    AuthRBAC.emergency_global_revocation(reason=payload.get("reason") or "emergency global revocation")
    return _api_success({"status": "global_revocation_complete", "reason": payload.get("reason") or "emergency global revocation"}, 200)


@_idempotent_route("/auth/account/lockouts", methods=["GET"])
@require_auth("manage:users")
def list_account_lockouts_route():
    """Expose only tenant-authorized active lockouts to security administrators."""
    caller = get_current_user()
    requested_tenant = request.args.get("tenant_id")
    tenant_id = str(requested_tenant or caller.tenant_id)
    if tenant_id != caller.tenant_id and not AuthRBAC.check_permission(caller, "manage:all_tenants"):
        return _api_error("tenant_access_denied", "Access to this tenant scope is forbidden.", 403)

    limit = min(max(request.args.get("limit", 50, type=int), 1), 100)
    offset = max(request.args.get("offset", 0, type=int), 0)
    with SessionLocal() as session:
        total = session.query(UserAccount).filter_by(tenant_id=tenant_id, status="locked").count()
        rows = session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            status="locked",
        ).order_by(UserAccount.updated_at.asc()).offset(offset).limit(limit).all()
    items = []
    for account in rows:
        locked_until = _check_account_lockout(account)
        if locked_until is None:
            continue
        attrs = dict(account.attributes or {})
        items.append({
            "user_id": account.id,
            "username": account.username,
            "email": account.email,
            "failed_attempts": int(attrs.get("failed_login_count", 0) or 0),
            "lockout_count": int(attrs.get("lockout_count", 0) or 0),
            "last_failed_login_at": attrs.get("last_failed_login_at"),
            "locked_until": locked_until.isoformat(),
        })
    with SessionLocal() as session:
        total = session.query(UserAccount).filter_by(tenant_id=tenant_id, status="locked").count()
    return _api_success({
        "tenant_id": tenant_id,
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }, 200)


@_idempotent_route("/auth/account/unlock", methods=["POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def unlock_account_route():
    """Allow security operators to reset an account lock and clear failed-login state."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    reason = _validated_recovery_reason(payload)
    if reason is None:
        return _api_error("reason_required", "Provide a reason between 8 and 512 characters.", 400)
    user_id = payload.get("user_id")
    caller = get_current_user()
    tenant_id = str(payload.get("tenant_id") or caller.tenant_id)
    if not user_id:
        return _api_error("invalid_request", "user_id is required.", 400)
    if tenant_id != caller.tenant_id and not AuthRBAC.check_permission(caller, "manage:all_tenants"):
        return _api_error("tenant_access_denied", "Access to this tenant scope is forbidden.", 403)

    session = SessionLocal()
    try:
        record = session.query(UserAccount).filter_by(
            id=str(user_id),
            tenant_id=str(tenant_id),
        ).with_for_update().first()
        if record is None:
            return _api_error("resource_not_found", "User account not found for this tenant.", 404)
        if record.status != "locked":
            return _api_error("account_status_conflict", "Only a locked account can be unlocked.", 409)
        try:
            _reset_account_login_throttle(str(tenant_id), record.id)
        except RuntimeError:
            return _api_error("rate_limiter_unavailable", "Account unlock is temporarily unavailable.", 503)

        _clear_login_failures(record)
        record.status = "active"
        record.authorization_version = int(record.authorization_version or 0) + 1
        event_time = _now_utc()
        session_ids = [
            row.id for row in session.query(UserSession.id).filter_by(
                tenant_id=str(tenant_id),
                user_id=record.id,
                active=True,
            ).all()
        ]
        if session_ids:
            session.query(UserSession).filter(
                UserSession.id.in_(session_ids),
            ).update(
                {
                    UserSession.active: False,
                    UserSession.state: "REVOKED",
                    UserSession.revoked_at: event_time,
                },
                synchronize_session=False,
            )
        _upsert_user_identity(session, record)
        attributes = dict(record.attributes or {})
        event_id = f"{record.id}:unlock:{uuid.uuid4().hex}"
        email_status = "skipped_unverified"
        if (
            attributes.get("email_verified") is True
            and isinstance(record.email, str)
            and record.email.strip()
        ):
            from communications.email_catalog import queue_catalog_email_for_account

            notification = queue_catalog_email_for_account(
                session,
                key="account_restored",
                tenant_id=str(tenant_id),
                account=record,
                event_id=event_id,
                action_url=app_url("/dashboard"),
                event_timestamp=event_time,
                idempotency_key=f"account-unlocked/{record.id}/{event_id}",
                details={
                    "recipient_s_name": (
                        str(attributes.get("display_name") or "").strip()
                        or record.username
                    ),
                    "account_identifier": record.username,
                    "confirmation_of_restored_access": (
                        "Your PesaGuard account has been unlocked after review. Sign in and review your recent account activity."
                    ),
                    "restoration_timestamp": event_time,
                    "available_next_steps": "Sign in and review your recent account activity.",
                    "sign_in_link": app_url("/sign-in"),
                    "support_information": "Contact support@pesaguard.co.ke if you need help.",
                },
            )
            email_status = "queued" if notification is not None else "suppressed"
        session.add(ActionAuditEntry(
            tenant_id=str(tenant_id),
            actor=str(caller.user_id),
            actor_id=str(caller.user_id),
            actor_type="user",
            action="login.account_unlocked",
            category="authentication",
            outcome="success",
            resource_type="user_identity",
            resource_id=record.id,
            details={"reason": reason, "recovery_action": "manual_unlock"},
            idempotency_key=f"login.account_unlocked:{record.id}:{event_id}",
        ))
        session.commit()
        for session_id in session_ids:
            try:
                AuthRBAC.revoke_session_tokens(session_id, reason="account unlocked")
            except AuthenticationUnavailable:
                logger.exception(
                    "Refresh-token revocation failed after account unlock (user_id=%s).",
                    record.id,
                )
        return _api_success({
            "status": "account_unlocked",
            "tenant_id": str(tenant_id),
            "user_id": str(user_id),
            "email_status": email_status,
        }, 200)
    finally:
        session.close()


def _invalidate_account_recovery_challenges(
    session,
    account: UserAccount,
    now: datetime,
) -> None:
    session.query(PasswordResetState).filter_by(
        tenant_id=account.tenant_id,
        user_id=account.id,
        status="PENDING",
    ).update(
        {
            PasswordResetState.status: "REVOKED",
            PasswordResetState.consumed_at: now,
        },
        synchronize_session=False,
    )
    if not account.email:
        return
    challenges = session.query(CommunicationOtpChallenge).filter(
        CommunicationOtpChallenge.tenant_id == account.tenant_id,
        CommunicationOtpChallenge.recipient == account.email,
        CommunicationOtpChallenge.purpose.in_([
            "email_verification",
            "password_reset",
            "session_step_up",
        ]),
        CommunicationOtpChallenge.consumed_at.is_(None),
    ).with_for_update().all()
    for challenge in challenges:
        challenge.consumed_at = now
        challenge.code_hash = ""
        challenge.context_json = {
            "user_id": account.id,
            "delivery_status": "INVALIDATED",
        }


def _transition_user_account_status(
    tenant_id: str,
    user_id: str,
    *,
    target_status: str,
):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _api_error("invalid_request", "A JSON object is required.", 400)
    reason_categories = {
        "security_review": "Security review",
        "policy_compliance": "Policy compliance review",
        "legal_requirement": "Legal requirement",
        "administrative_review": "Administrative review",
    }
    reason_category = payload.get("reason_category")
    if reason_category not in reason_categories:
        return _api_error("invalid_reason_category", "Choose a permitted reason category.", 400)
    compromise_confirmed = payload.get("compromise_confirmed", False)
    if not isinstance(compromise_confirmed, bool):
        return _api_error("invalid_compromise_confirmation", "compromise_confirmed must be a boolean.", 400)
    if compromise_confirmed and (
        target_status != "suspended" or reason_category != "security_review"
    ):
        return _api_error(
            "invalid_compromise_confirmation",
            "Confirmed compromise requires a security-review suspension.",
            400,
        )
    compromise_reason = (
        _validated_recovery_reason(payload) if compromise_confirmed else None
    )
    if compromise_confirmed and compromise_reason is None:
        return _api_error("reason_required", "Provide a reason between 8 and 512 characters.", 400)

    caller = get_current_user()
    normalized_tenant = str(tenant_id or "").strip()
    if not normalized_tenant or not user_id:
        return _api_error("invalid_request", "A tenant and user account are required.", 400)
    event_time = _now_utc()
    session_ids: list[str] = []
    try:
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=normalized_tenant,
            ).with_for_update().one_or_none()
            if account is None:
                return _api_error("resource_not_found", "User account not found for this tenant.", 404)
            attributes = dict(account.attributes or {})
            recovery_required = attributes.get("security_recovery_required") is True
            if target_status == "active" and recovery_required:
                return _api_error(
                    "credential_reset_required",
                    "Complete an email-verified password reset before restoring this account.",
                    409,
                )
            if account.status == target_status:
                if (
                    target_status == "suspended"
                    and compromise_confirmed
                    and not recovery_required
                ):
                    attributes["security_recovery_required"] = True
                    account.attributes = attributes
                    account.authorization_version = int(account.authorization_version or 0) + 1
                    account.updated_at = event_time
                    _upsert_user_identity(session, account)
                    _invalidate_account_recovery_challenges(
                        session,
                        account,
                        event_time,
                    )
                    event_id = f"{account.id}:security-recovery-required:{uuid.uuid4().hex}"
                    session.add(ActionAuditEntry(
                        tenant_id=normalized_tenant,
                        actor=str(caller.user_id),
                        actor_type="user",
                        action="account.security_recovery_required",
                        category="security",
                        outcome="success",
                        resource_type="user_account",
                        resource_id=account.id,
                        details={
                            "reason_category": reason_category,
                            "credential_reset_required": True,
                            "review_reason": compromise_reason,
                        },
                        idempotency_key=f"account.security-recovery-required:{account.id}:{event_id}",
                    ))
                    session.commit()
                return _api_success({
                    "status": target_status,
                    "user_id": account.id,
                    "email_status": "unchanged",
                    "credential_reset_required": recovery_required or compromise_confirmed,
                }, 200)
            allowed_transitions = {
                "suspended": {"active", "locked"},
                "disabled": {"active", "locked"},
                "active": {"suspended", "disabled", "deactivated", "deletion_pending"},
            }
            if account.status not in allowed_transitions.get(target_status, set()):
                return _api_error(
                    "account_status_conflict",
                    f"An account cannot transition from {account.status} to {target_status}.",
                    409,
                )
            if target_status in {"suspended", "disabled"} and _account_is_last_active_organization_admin(
                session,
                account,
            ):
                return _api_error(
                    "last_active_administrator",
                    "Transfer organization ownership before restricting this account.",
                    409,
                )

            verified_email = (
                attributes.get("email_verified") is True
                and isinstance(account.email, str)
                and bool(account.email.strip())
            )
            event_id = f"{account.id}:{target_status}:{uuid.uuid4().hex}"
            if verified_email:
                from pesaguard_backend_pipeline.communications.email_catalog import (
                    queue_catalog_email_for_account,
                )

                if target_status == "suspended":
                    queue_catalog_email_for_account(
                        session,
                        key="account_suspended",
                        tenant_id=normalized_tenant,
                        account=account,
                        event_id=event_id,
                        action_url=app_url("/dashboard"),
                        event_timestamp=event_time,
                        idempotency_key=f"account-suspended/{account.id}/{event_id}",
                        details={
                            "recipient_s_name": (
                                str(attributes.get("display_name") or "").strip()
                                or account.username
                            ),
                            "account_identifier": account.username,
                            "suspension_status": "Suspended",
                            "effective_timestamp": event_time,
                            "permitted_reason_category": reason_categories[reason_category],
                            "access_restrictions": (
                                "Sign-in and protected account access are disabled until access is restored."
                            ),
                            "required_next_steps": (
                                "Contact PesaGuard support and reference this account notice."
                            ),
                            "appeal_or_support_instructions": (
                                "Contact support@pesaguard.co.ke to request a review."
                            ),
                        },
                    )

            previous_status = account.status
            account.status = target_status
            if target_status == "suspended" and compromise_confirmed:
                attributes["security_recovery_required"] = True
                account.attributes = attributes
            account.authorization_version = int(account.authorization_version or 0) + 1
            account.updated_at = event_time
            _upsert_user_identity(session, account)
            if target_status in {"suspended", "disabled"}:
                _invalidate_account_recovery_challenges(session, account, event_time)
            if target_status == "active" and previous_status == "deletion_pending":
                pending_deletion = session.query(AccountLifecycleRequest).filter_by(
                    tenant_id=normalized_tenant,
                    user_id=account.id,
                    request_type="deletion",
                    status="approved",
                ).with_for_update().one_or_none()
                if pending_deletion is None:
                    session.rollback()
                    return _api_error(
                        "account_status_conflict",
                        "The approved deletion request could not be located for restoration.",
                        409,
                    )
                pending_deletion.status = "cancelled"
                pending_deletion.reviewed_by = str(caller.user_id)
                previous_review_reason = decrypt_value(pending_deletion.review_reason) if pending_deletion.review_reason else ""
                pending_deletion.review_reason = encrypt_value(
                    "\n".join(filter(None, (
                        previous_review_reason,
                        f"Cancelled during account restoration ({reason_categories[reason_category]}).",
                    )))
                )
                pending_deletion.resolved_at = event_time
                pending_deletion.updated_at = event_time
                session.add(ActionAuditEntry(
                    tenant_id=normalized_tenant,
                    actor=str(caller.user_id),
                    actor_id=str(caller.user_id),
                    actor_type="user",
                    action="account.lifecycle_request.cancelled",
                    category="compliance",
                    outcome="success",
                    resource_type="account_lifecycle_request",
                    resource_id=pending_deletion.id,
                    details={
                        "request_type": "deletion",
                        "previous_status": "approved",
                        "reason_category": reason_category,
                    },
                    idempotency_key=f"account-lifecycle-restore:{pending_deletion.id}:{event_id}",
                ))
            if target_status in {"suspended", "disabled"}:
                session_ids = [
                    row.id for row in session.query(UserSession.id).filter_by(
                        tenant_id=normalized_tenant,
                        user_id=account.id,
                        active=True,
                    ).all()
                ]
                if session_ids:
                    session.query(UserSession).filter(
                        UserSession.id.in_(session_ids),
                    ).update(
                        {
                            UserSession.active: False,
                            UserSession.state: "REVOKED",
                            UserSession.revoked_at: event_time,
                        },
                        synchronize_session=False,
                    )
            elif verified_email:
                from pesaguard_backend_pipeline.communications.email_catalog import (
                    queue_catalog_email_for_account,
                )

                queue_catalog_email_for_account(
                    session,
                    key="account_restored",
                    tenant_id=normalized_tenant,
                    account=account,
                    event_id=event_id,
                    action_url=app_url("/dashboard"),
                    event_timestamp=event_time,
                    idempotency_key=f"account-restored/{account.id}/{event_id}",
                    details={
                        "recipient_s_name": (
                            str(attributes.get("display_name") or "").strip()
                            or account.username
                        ),
                        "account_identifier": account.username,
                        "confirmation_of_restored_access": (
                            "Your PesaGuard account is active and account access has been restored."
                        ),
                        "restoration_timestamp": event_time,
                        "available_next_steps": "Sign in and review your recent account activity.",
                        "sign_in_link": app_url("/sign-in"),
                        "support_information": "Contact support@pesaguard.co.ke if you need help.",
                    },
                )
            session.add(ActionAuditEntry(
                tenant_id=normalized_tenant,
                actor=str(caller.user_id),
                actor_type="user",
                action=f"account.{target_status}",
                category="security",
                outcome="success",
                resource_type="user_account",
                resource_id=account.id,
                details={
                    "previous_status": previous_status,
                    "new_status": target_status,
                    "reason_category": reason_category,
                    "credential_reset_required": (
                        target_status == "suspended" and compromise_confirmed
                    ),
                    "review_reason": compromise_reason,
                },
                idempotency_key=f"account.status:{account.id}:{event_id}",
            ))
            session.commit()
    except SQLAlchemyError:
        logger.exception(
            "User account status transition failed (tenant_id=%s, user_id=%s, target_status=%s).",
            normalized_tenant,
            user_id,
            target_status,
        )
        return _api_error("account_status_update_failed", "The account status could not be updated. Retry safely.", 503)

    for session_id in session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason=f"account {target_status}")
        except Exception as error:
            logger.error(
                "Suspended account session-token revocation failed (user_id=%s, error_type=%s).",
                user_id,
                type(error).__name__,
            )
    return _api_success({
        "status": target_status,
        "user_id": user_id,
        "email_status": "queued" if verified_email else "skipped_unverified",
        "credential_reset_required": (
            target_status == "suspended" and compromise_confirmed
        ),
    }, 200)


def _account_is_last_active_organization_admin(session, account: UserAccount) -> bool:
    organization_ids = {
        row.id
        for row in session.query(Organization.id).filter_by(
            tenant_id=account.tenant_id,
            owner_user_id=account.id,
        ).all()
    }
    organization_ids.update(
        row.organization_id
        for row in session.query(OrganizationMembership.organization_id).filter_by(
            tenant_id=account.tenant_id,
            user_id=account.id,
            role="owner",
            active=True,
        ).all()
    )
    for organization_id in organization_ids:
        another_active_owner = (
            session.query(OrganizationMembership.id)
            .join(UserAccount, UserAccount.id == OrganizationMembership.user_id)
            .filter(
                OrganizationMembership.tenant_id == account.tenant_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.role == "owner",
                OrganizationMembership.active.is_(True),
                OrganizationMembership.user_id != account.id,
                UserAccount.tenant_id == account.tenant_id,
                UserAccount.status == "active",
            )
            .first()
        )
        if another_active_owner is None:
            return True
    return False


@_idempotent_route("/auth/admin/accounts/<tenant_id>/<user_id>/suspend", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def suspend_user_account_route(tenant_id: str, user_id: str):
    return _transition_user_account_status(tenant_id, user_id, target_status="suspended")


@_idempotent_route("/auth/admin/accounts/<tenant_id>/<user_id>/restore", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def restore_user_account_route(tenant_id: str, user_id: str):
    return _transition_user_account_status(tenant_id, user_id, target_status="active")


@_idempotent_route("/auth/admin/accounts/<tenant_id>/<user_id>/disable", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def disable_user_account_route(tenant_id: str, user_id: str):
    return _transition_user_account_status(tenant_id, user_id, target_status="disabled")


@_idempotent_route("/auth/admin/account-lifecycle-requests", methods=["GET"])
@require_auth("manage:all_tenants")
def list_admin_account_lifecycle_requests():
    caller = get_current_user()
    status = str(request.args.get("status") or "pending_review").strip()
    if status not in {"pending_review", "approved", "rejected", "cancelled", "completed"}:
        return _api_error("invalid_lifecycle_status", "Choose a valid lifecycle request status.", 400)
    tenant_id = str(request.args.get("tenant_id") or "").strip()
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except (TypeError, ValueError):
        return _api_error("invalid_pagination", "limit and offset must be integers.", 400)
    if tenant_id and tenant_id != caller.tenant_id and not AuthRBAC.check_permission(
        caller,
        "manage:all_tenants",
    ):
        return _api_error("tenant_access_denied", "Access to this tenant scope is forbidden.", 403)

    with SessionLocal() as session:
        query = session.query(AccountLifecycleRequest).filter(
            AccountLifecycleRequest.status == status,
        )
        if tenant_id:
            query = query.filter(AccountLifecycleRequest.tenant_id == tenant_id)
        total = query.count()
        records = query.order_by(
            AccountLifecycleRequest.created_at.asc(),
            AccountLifecycleRequest.id.asc(),
        ).offset(offset).limit(limit).all()
    return _api_success({
        "items": [_account_lifecycle_payload(record) for record in records],
        "total": total,
        "limit": limit,
        "offset": offset,
    }, 200)


@_idempotent_route("/auth/admin/account-lifecycle-requests/<request_id>/review", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def review_account_lifecycle_request(request_id: str):
    payload = request.get_json(silent=True)
    allowed_fields = {
        "decision",
        "reason",
        "mfa_code",
        "recovery_code",
        "mfa_challenge_id",
    }
    if not isinstance(payload, dict) or set(payload) - allowed_fields:
        return _api_error("invalid_request", "Only decision, reason, and MFA proof fields are accepted.", 400)
    decision = payload.get("decision")
    if decision not in {"approve", "reject"}:
        return _api_error("invalid_decision", "Choose approve or reject.", 400)
    reason = payload.get("reason")
    if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 1000:
        return _api_error("invalid_reason", "Provide a reason between 10 and 1,000 characters.", 400)

    caller = get_current_user()
    now = _now_utc()
    revoked_session_ids: list[str] = []
    account_status = ""
    try:
        with SessionLocal() as session:
            record = session.query(AccountLifecycleRequest).filter_by(
                id=request_id,
            ).with_for_update().one_or_none()
            if record is None:
                return _api_error("lifecycle_request_not_found", "The account lifecycle request was not found.", 404)
            if record.status != "pending_review":
                return _api_error("invalid_lifecycle_transition", "Only requests awaiting review can be decided.", 409)

            account = session.query(UserAccount).filter_by(
                id=record.user_id,
                tenant_id=record.tenant_id,
            ).with_for_update().one_or_none()
            if account is None:
                return _api_error("account_unavailable", "The requested account is unavailable.", 409)
            previous_status = account.status

            if decision == "reject":
                record.status = "rejected"
                record.resolved_at = now
                action = "account.lifecycle_request.rejected"
            else:
                if account.status not in {"active", "locked"}:
                    return _api_error(
                        "account_status_conflict",
                        "Only an active or locked account can enter a requested lifecycle state.",
                        409,
                    )
                if _account_is_last_active_organization_admin(session, account):
                    return _api_error(
                        "last_active_administrator",
                        "Transfer organization ownership before restricting this account.",
                        409,
                    )
                account.status = (
                    "deactivated"
                    if record.request_type == "deactivation"
                    else "deletion_pending"
                )
                account.authorization_version = int(account.authorization_version or 0) + 1
                account.updated_at = now
                _upsert_user_identity(session, account)
                _invalidate_account_recovery_challenges(session, account, now)
                account_status = account.status
                if record.request_type == "deactivation":
                    record.status = "completed"
                    record.resolved_at = now
                else:
                    record.status = "approved"
                    record.resolved_at = None

                revoked_session_ids = [
                    row.id for row in session.query(UserSession.id).filter_by(
                        tenant_id=record.tenant_id,
                        user_id=record.user_id,
                        active=True,
                    ).all()
                ]
                if revoked_session_ids:
                    session.query(UserSession).filter(
                        UserSession.id.in_(revoked_session_ids),
                    ).update(
                        {
                            UserSession.active: False,
                            UserSession.state: "REVOKED",
                            UserSession.revoked_at: now,
                        },
                        synchronize_session=False,
                    )
                action = "account.lifecycle_request.approved"

            record.reviewed_by = str(caller.user_id)
            record.review_reason = encrypt_value(reason.strip())
            record.updated_at = now
            session.add(ActionAuditEntry(
                tenant_id=record.tenant_id,
                actor=str(caller.user_id),
                actor_id=str(caller.user_id),
                actor_type="user",
                action=action,
                category="compliance",
                outcome="success",
                resource_type="account_lifecycle_request",
                resource_id=record.id,
                details={
                    "request_type": record.request_type,
                    "previous_account_status": previous_status,
                    "account_status": account_status or previous_status,
                    "request_status": record.status,
                    "reason_recorded": True,
                    "reason_hash": hashlib.sha256(reason.strip().encode("utf-8")).hexdigest(),
                },
                idempotency_key=f"account-lifecycle-review:{record.id}:{record.status}",
            ))
            session.commit()
            request_payload = _account_lifecycle_payload(record)
    except SQLAlchemyError:
        logger.exception("Account lifecycle request review failed (request_id=%s).", request_id)
        return _api_error("lifecycle_review_unavailable", "The request could not be reviewed. Retry safely.", 503)

    for session_id in revoked_session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason=f"account {account_status}")
        except AuthenticationUnavailable:
            logger.exception(
                "Account lifecycle session revocation failed (request_id=%s, session_id=%s).",
                request_id,
                session_id,
            )
            return _api_error(
                "session_revocation_incomplete",
                "The account is blocked, but session-token cleanup is incomplete. Contact support.",
                503,
            )
    return _api_success({
        "request": request_payload,
        "account_status": account_status or previous_status,
    }, 200)


@_idempotent_route("/auth/admin/account-lifecycle-requests/<request_id>/complete", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def complete_account_deletion_request(request_id: str):
    payload = request.get_json(silent=True)
    allowed_fields = {"reason", "mfa_code", "recovery_code", "mfa_challenge_id"}
    if not isinstance(payload, dict) or set(payload) - allowed_fields:
        return _api_error("invalid_request", "Only a reason and MFA proof fields are accepted.", 400)
    reason = payload.get("reason")
    if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 1000:
        return _api_error("invalid_reason", "Provide a reason between 10 and 1,000 characters.", 400)

    caller = get_current_user()
    now = _now_utc()
    revoked_session_ids: list[str] = []
    try:
        with SessionLocal() as session:
            record = session.query(AccountLifecycleRequest).filter_by(
                id=request_id,
                request_type="deletion",
                status="approved",
            ).with_for_update().one_or_none()
            if record is None:
                return _api_error(
                    "deletion_not_approved",
                    "Only an approved deletion request can be completed.",
                    409,
                )
            account = session.query(UserAccount).filter_by(
                id=record.user_id,
                tenant_id=record.tenant_id,
                status="deletion_pending",
            ).with_for_update().one_or_none()
            if account is None:
                return _api_error(
                    "account_status_conflict",
                    "The account is not awaiting approved deletion.",
                    409,
                )

            account.status = "deleted"
            account.authorization_version = int(account.authorization_version or 0) + 1
            account.updated_at = now
            _upsert_user_identity(session, account)
            _invalidate_account_recovery_challenges(session, account, now)
            record.status = "completed"
            record.reviewed_by = str(caller.user_id)
            previous_review_reason = decrypt_value(record.review_reason) if record.review_reason else ""
            record.review_reason = encrypt_value(
                "\n".join(filter(None, (
                    previous_review_reason,
                    f"Completion: {reason.strip()}",
                )))
            )
            record.resolved_at = now
            record.updated_at = now

            revoked_session_ids = [
                row.id for row in session.query(UserSession.id).filter_by(
                    tenant_id=record.tenant_id,
                    user_id=record.user_id,
                    active=True,
                ).all()
            ]
            if revoked_session_ids:
                session.query(UserSession).filter(
                    UserSession.id.in_(revoked_session_ids),
                ).update(
                    {
                        UserSession.active: False,
                        UserSession.state: "REVOKED",
                        UserSession.revoked_at: now,
                    },
                    synchronize_session=False,
                )
            session.add(ActionAuditEntry(
                tenant_id=record.tenant_id,
                actor=str(caller.user_id),
                actor_id=str(caller.user_id),
                actor_type="user",
                action="account.deletion.completed",
                category="compliance",
                outcome="success",
                resource_type="user_account",
                resource_id=account.id,
                details={
                    "request_id": record.id,
                    "previous_status": "deletion_pending",
                    "new_status": "deleted",
                    "reason_recorded": True,
                    "reason_hash": hashlib.sha256(reason.strip().encode("utf-8")).hexdigest(),
                    "records_preserved": True,
                },
                idempotency_key=f"account-deletion-completed:{record.id}",
            ))
            session.commit()
            request_payload = _account_lifecycle_payload(record)
            user_id = account.id
    except SQLAlchemyError:
        logger.exception("Account deletion completion failed (request_id=%s).", request_id)
        return _api_error("account_deletion_unavailable", "The approved deletion could not be completed. Retry safely.", 503)

    for session_id in revoked_session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason="account deleted")
        except AuthenticationUnavailable:
            logger.exception(
                "Deleted account session revocation failed (user_id=%s, session_id=%s).",
                user_id,
                session_id,
            )
            return _api_error(
                "session_revocation_incomplete",
                "The account is blocked, but session-token cleanup is incomplete. Contact support.",
                503,
            )
    return _api_success({
        "request": request_payload,
        "account_status": "deleted",
        "records_preserved": True,
    }, 200)


@_idempotent_route("/auth/service-credentials/<credential_id>/revoke", methods=["POST"])
@require_auth("manage:settings")
def revoke_service_credential_route(credential_id: str):
    """Revoke a workload or service credential and preserve the audit trail."""
    payload = request.json or {}
    tenant_id = str(payload.get("tenant_id") or get_current_user().tenant_id)
    AuthRBAC.revoke_service_credential(str(credential_id), tenant_id, reason=payload.get("reason") or "service credential revoked")
    return _api_success({"status": "service_credential_revoked", "credential_id": str(credential_id), "tenant_id": tenant_id}, 200)


@_idempotent_route("/auth/sessions", methods=["GET"])
@require_auth()
def list_sessions():
    """List the caller's sessions, or all tenant sessions for user managers."""
    current_user = get_current_user()
    session = SessionLocal()
    try:
        query = session.query(UserSession).filter(UserSession.tenant_id == current_user.tenant_id)
        if "manage:users" not in current_user.permissions:
            query = query.filter(UserSession.user_id == current_user.user_id)
        records = query.order_by(UserSession.last_activity_at.desc()).all()
        active_ips = {row.ip_address for row in records if row.ip_address}
        active_agents = {row.user_agent for row in records if row.user_agent}
        return _api_success({
            "sessions": [{
                "session_id": row.id,
                "user_id": row.user_id,
                "tenant_id": row.tenant_id,
                "organization_id": row.organization_id,
                "device_id": row.device_id,
                "user_agent": row.user_agent,
                "ip_address": row.ip_address,
                "location_info": row.location_info,
                "state": row.state,
                "active": row.active,
                "authentication_method": row.authentication_method,
                "mfa_verified": row.mfa_verified,
                "created_at": row.issued_at.isoformat() if row.issued_at else None,
                "last_activity_at": row.last_activity_at.isoformat() if row.last_activity_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "absolute_expires_at": row.absolute_expires_at.isoformat() if row.absolute_expires_at else None,
                "suspicious": bool(row.ip_address and len(active_ips) > 3) or bool(row.user_agent and len(active_agents) > 3),
            } for row in records]}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/sessions/<session_id>/revoke", methods=["POST"])
@require_auth()
def revoke_session_route(session_id):
    """Revoke a device session and persist the session state."""
    tenant_id = get_current_user().tenant_id
    session = SessionLocal()
    try:
        current_user = get_current_user()
        record = session.query(UserSession).filter_by(id=session_id, tenant_id=tenant_id).first()
        if not record:
            return _api_error("resource_not_found", "Session not found for this tenant.", 404)
        if record.user_id != current_user.user_id and "manage:users" not in current_user.permissions:
            return _api_error("permission_denied", "You cannot revoke another user's session.", 403)

        record.active = False
        record.state = "REVOKED"
        record.revoked_at = datetime.now(timezone.utc)
        try:
            AuthRBAC.revoke_session_tokens(session_id)
        except AuthenticationUnavailable:
            session.rollback()
            return _api_error("authentication_unavailable", "Session revocation is temporarily unavailable.", 503)
        session.commit()
        return _api_success({"status": "revoked", "session_id": record.id, "tenant_id": tenant_id}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/sessions/<session_id>/renew", methods=["POST"])
@require_auth()
def renew_session_route(session_id):
    """Renew activity and idle validity without extending the absolute session limit."""
    current_user = get_current_user()
    session = SessionLocal()
    try:
        record = session.query(UserSession).filter_by(id=session_id, tenant_id=current_user.tenant_id, user_id=current_user.user_id).first()
        if record is None:
            return _api_error("resource_not_found", "Session not found.", 404)
        if record.state != "ACTIVE" or not record.active:
            return _api_error("session_expired", "Session is no longer renewable.", 401)
        now = _now_utc()
        metadata = dict(record.session_metadata or {})
        policy = metadata.get("session_policy")
        if not isinstance(policy, dict):
            policy = session_policy_for_roles(metadata.get("roles", []))
        absolute_expires_at = record.absolute_expires_at
        if absolute_expires_at is not None and _is_expired(absolute_expires_at):
            record.active = False
            record.state = "EXPIRED"
            session.commit()
            return _api_error("session_expired", "Session is no longer renewable.", 401)
        if absolute_expires_at is not None and absolute_expires_at.tzinfo is None:
            absolute_expires_at = absolute_expires_at.replace(tzinfo=timezone.utc)
        record.last_activity_at = now
        record.expires_at = min(
            now + timedelta(seconds=policy["idle_timeout_seconds"]),
            absolute_expires_at or now + timedelta(seconds=policy["absolute_lifetime_seconds"]),
        )
        session.commit()
        return _api_success({"session_id": record.id, "state": record.state, "last_activity_at": record.last_activity_at.isoformat()}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/logout", methods=["POST"])
@require_auth()
def logout_current_session():
    """Revoke one caller-owned session and its refresh-token family."""
    current_user = get_current_user()
    session_id = str((request.get_json(silent=True) or {}).get("session_id") or "").strip()
    if not session_id:
        return _api_error("invalid_request", "session_id is required.", 400)
    return revoke_session_route(session_id)


@_idempotent_route("/auth/logout-all", methods=["POST"])
@require_auth()
def logout_all_sessions():
    """Revoke every active session and refresh-token family for the caller."""
    current_user = get_current_user()
    session = SessionLocal()
    session_ids = []
    try:
        records = session.query(UserSession).filter_by(user_id=current_user.user_id, tenant_id=current_user.tenant_id, active=True).all()
        session_ids = [record.id for record in records]
        for record in records:
            record.active = False
            record.state = "REVOKED"
            record.revoked_at = _now_utc()
        session.commit()
    finally:
        session.close()
    for session_id in session_ids:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason="logout all devices")
        except AuthenticationUnavailable:
            logger.exception("Failed revoking refresh tokens for session %s", session_id)
    return _api_success({"status": "logged_out_all_devices", "revoked_sessions": len(session_ids)}, 200)


@_idempotent_route("/auth/devices", methods=["GET"])
@require_auth()
def list_devices():
    """List durable device identities owned by the caller, or by its tenant when managing users."""
    user = get_current_user()
    session = SessionLocal()
    try:
        query = session.query(DeviceIdentity).filter(DeviceIdentity.tenant_id == user.tenant_id)
        if "manage:users" not in user.permissions:
            query = query.filter(DeviceIdentity.user_id == user.user_id)
        rows = query.order_by(DeviceIdentity.last_seen_at.desc()).limit(500).all()
        return _api_success({
            "devices": [{
                "id": row.id,
                "user_id": row.user_id,
                "device_id": row.device_id,
                "device_name": row.device_name,
                "browser": row.browser,
                "operating_system": row.operating_system,
                "user_agent": row.user_agent,
                "first_seen": row.first_seen_at.isoformat() if row.first_seen_at else None,
                "last_seen": row.last_seen_at.isoformat() if row.last_seen_at else None,
                "last_ip": row.last_ip_address,
                "session_count": row.session_count,
                "trusted": row.trusted,
                "trusted_expires_at": row.trusted_expires_at.isoformat() if row.trusted_expires_at else None,
                "trust_expired": bool(row.trusted and (row.trusted_expires_at is None or _is_expired(row.trusted_expires_at))),
                "state": "revoked" if row.revoked_at else "active",
                "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
            } for row in rows]}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/devices/<device_id>/push-token", methods=["POST"])
@require_auth()
def register_device_push_token(device_id: str):
    """Register or rotate the caller-owned device's FCM token."""
    user = get_current_user()
    payload = request.get_json(silent=True) or {}
    token = payload.get("fcm_token")
    if not isinstance(token, str) or not token.strip() or len(token) > 4096:
        return _api_error("invalid_request", "fcm_token must contain 1 to 4096 characters.", 400)
    session = SessionLocal()
    try:
        device = session.query(DeviceIdentity).filter_by(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            device_id=device_id,
            revoked_at=None,
        ).first()
        if device is None:
            return _api_error("resource_not_found", "Active device not found for this user and tenant.", 404)
        device.fcm_token_encrypted = encrypt_value(token.strip())
        device.fcm_token_updated_at = _now_utc()
        session.commit()
        return _api_success({
            "device_id": device.device_id,
            "push_registration": "registered",
            "updated_at": device.fcm_token_updated_at.isoformat(),
        }, 200)
    finally:
        session.close()


@_idempotent_route("/auth/devices/<device_id>/push-token", methods=["DELETE"])
@require_auth()
def revoke_device_push_token(device_id: str):
    """Remove push delivery for the caller-owned device."""
    user = get_current_user()
    session = SessionLocal()
    try:
        device = session.query(DeviceIdentity).filter_by(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            device_id=device_id,
        ).first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        device.fcm_token_encrypted = None
        device.fcm_token_updated_at = None
        session.commit()
        return _api_success({"device_id": device.device_id, "push_registration": "revoked"}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/devices/<device_id>/rename", methods=["POST"])
@require_auth()
def rename_device(device_id: str):
    """Set a caller-visible name for an owned device identity."""
    user = get_current_user()
    payload = request.get_json(silent=True) or {}
    name = payload.get("device_name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 128:
        return _api_error("invalid_request", "device_name must contain 1 to 128 characters.", 400)
    session = SessionLocal()
    try:
        query = session.query(DeviceIdentity).filter_by(tenant_id=user.tenant_id, device_id=device_id)
        if "manage:users" not in user.permissions:
            query = query.filter_by(user_id=user.user_id)
        device = query.first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        device.device_name = name.strip()
        session.commit()
        return _api_success({"device_id": device.device_id, "device_name": device.device_name}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/devices/<device_id>/trust", methods=["POST"])
@require_auth()
def trust_device(device_id: str):
    """Require a fresh MFA proof before marking an owned device as trusted."""
    user = get_current_user()
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("mfa_code") or payload.get("recovery_code") or "").strip()
    session = SessionLocal()
    try:
        device = session.query(DeviceIdentity).filter_by(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            device_id=device_id,
        ).first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        if device.revoked_at is not None:
            return _api_error("device_revoked", "A revoked device cannot be trusted.", 409)
        account = session.query(UserAccount).filter_by(id=user.user_id, tenant_id=user.tenant_id).first()
        if account is None or not account.mfa_enabled or not code or not _verify_mfa_code(account, code):
            session.rollback()
            return _api_error("mfa_required", "A valid MFA code is required to trust a device.", 401)
        device.trusted = True
        device.trusted_expires_at = _now_utc() + timedelta(days=30)
        session.commit()
        return _api_success({
            "device_id": device.device_id,
            "trusted": True,
            "trusted_expires_at": device.trusted_expires_at.isoformat(),
        }, 200)
    finally:
        session.close()


@_idempotent_route("/auth/devices/<device_id>/logout", methods=["POST"])
@require_auth()
def logout_device(device_id: str):
    """End sessions on one owned device without permanently revoking its identity."""
    user = get_current_user()
    session = SessionLocal()
    try:
        query = session.query(DeviceIdentity).filter_by(tenant_id=user.tenant_id, device_id=device_id)
        if "manage:users" not in user.permissions:
            query = query.filter_by(user_id=user.user_id)
        device = query.first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        device.fcm_token_encrypted = None
        device.fcm_token_updated_at = None
        session_ids = [row.id for row in session.query(UserSession.id).filter_by(
            tenant_id=device.tenant_id,
            user_id=device.user_id,
            device_id=device.device_id,
            active=True,
        ).all()]
        session.query(UserSession).filter(UserSession.id.in_(session_ids)).update({
            UserSession.active: False,
            UserSession.state: "REVOKED",
            UserSession.revoked_at: _now_utc(),
        }, synchronize_session=False)
        session.commit()
    finally:
        session.close()
    for session_id in session_ids:
        AuthRBAC.revoke_session_tokens(session_id, reason="device logout")
    return _api_success({"status": "device_logged_out", "device_id": device_id, "sessions_revoked": len(session_ids)}, 200)


@_idempotent_route("/auth/devices/<device_id>/revoke", methods=["POST"])
@require_auth()
def revoke_managed_device(device_id: str):
    """Persist a device revocation and invalidate all owned sessions and refresh tokens."""
    user = get_current_user()
    session = SessionLocal()
    try:
        query = session.query(DeviceIdentity).filter_by(tenant_id=user.tenant_id, device_id=device_id)
        if "manage:users" not in user.permissions:
            query = query.filter_by(user_id=user.user_id)
        device = query.first()
        if device is None:
            return _api_error("resource_not_found", "Device not found for this user and tenant.", 404)
        device.trusted = False
        device.trusted_expires_at = None
        device.revoked_at = device.revoked_at or _now_utc()
        device.fcm_token_encrypted = None
        device.fcm_token_updated_at = None
        session_ids = [row.id for row in session.query(UserSession.id).filter_by(
            tenant_id=device.tenant_id,
            user_id=device.user_id,
            device_id=device.device_id,
            active=True,
        ).all()]
        if session_ids:
            session.query(UserSession).filter(UserSession.id.in_(session_ids)).update({
                UserSession.active: False,
                UserSession.state: "REVOKED",
                UserSession.revoked_at: _now_utc(),
            }, synchronize_session=False)
        session.commit()
    finally:
        session.close()
    for session_id in session_ids:
        AuthRBAC.revoke_session_tokens(session_id, reason="device revoked")
    return _api_success({"status": "device_revoked", "device_id": device_id, "sessions_revoked": len(session_ids)}, 200)


_GOOGLE_OAUTH_COOKIE = "pesaguard_google_oauth"
_GOOGLE_OAUTH_TTL_SECONDS = 10 * 60
_GOOGLE_TOKEN_ENDPOINT = GOOGLE_TOKEN_ENDPOINT
_GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
_GOOGLE_JWKS_CLIENT = None


def _google_oauth_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        _jwt_signing_key(),
        salt="pesaguard-google-oauth-state-v1",
    )


def _google_jwks_client():
    global _GOOGLE_JWKS_CLIENT
    if _GOOGLE_JWKS_CLIENT is None:
        _GOOGLE_JWKS_CLIENT = jwt.PyJWKClient(
            _GOOGLE_JWKS_URI,
            cache_jwk_set=True,
            lifespan=300,
            timeout=5,
        )
    return _GOOGLE_JWKS_CLIENT


def _google_callback_cookie_options() -> Dict[str, Any]:
    return {
        "max_age": _GOOGLE_OAUTH_TTL_SECONDS,
        "path": "/",
        "secure": request.is_secure or runtime_environment() in {"production", "staging"},
        "httponly": True,
        "samesite": "Lax",
    }


def _google_no_store_response(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _clear_google_oauth_cookie(response: Response) -> Response:
    response.delete_cookie(
        _GOOGLE_OAUTH_COOKIE,
        path="/",
        secure=request.is_secure or runtime_environment() in {"production", "staging"},
        httponly=True,
        samesite="Lax",
    )
    return _google_no_store_response(response)


def _google_login_redirect(error_code: str, intent: str = "login") -> Response:
    destination = "/register" if intent == "register" else (
        "/settings/security" if intent == "link" else "/login"
    )
    return redirect(app_url(destination, query={"error": error_code}), code=302)


def _google_email_mfa_redirect(
    account: UserAccount,
    next_path: str,
    *,
    device_id: str,
    welcome_required: bool,
) -> Response:
    challenge_response = _start_login_email_mfa_challenge(
        account,
        next_path=next_path,
        device_id=device_id,
        risk_result={"risk_score": 0, "risk_level": "low", "signals": {"external_google": True}},
        authentication_method="google_oidc+email_otp",
        welcome_required=welcome_required,
    )
    if isinstance(challenge_response, tuple):
        challenge_response = challenge_response[0]
    challenge = challenge_response.get_json(silent=True) or {}
    if challenge.get("error") != "login_email_mfa_required":
        return _clear_google_oauth_cookie(_google_login_redirect("oauth_error"))
    params = {
        "challenge_id": challenge.get("login_challenge_id", ""),
        "tenant_id": challenge.get("login_challenge_tenant_id", ""),
        "email": challenge.get("masked_login_email", ""),
        "resend_at": challenge.get("login_challenge_resend_available_at", ""),
        "next": next_path,
    }
    return _clear_google_oauth_cookie(
        redirect(app_url("/mfa-challenge", query=params), code=302)
    )


def _google_error_response(code: str, status_code: int) -> Response:
    safe_code = code if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(code or "")) else "oauth_error"
    logger.warning(
        "Google OAuth callback redirected to sign-in "
        "(reason=%s, upstream_status=%s, request_id=%s).",
        safe_code,
        status_code,
        _request_id_value(),
    )
    response = _google_login_redirect(safe_code)
    return _clear_google_oauth_cookie(_google_no_store_response(response))


def _google_callback_error(code: str, intent: str = "login") -> Response:
    return _clear_google_oauth_cookie(_google_login_redirect(code, intent))


def _google_userinfo_from_id_token(token: str, client_id: str) -> Dict[str, Any]:
    return verify_google_id_token(token, client_id, _google_jwks_client)


def _consume_google_oauth_state(state: str, nonce: str):
    return consume_oauth_state(
        SessionLocal,
        state=state,
        nonce=nonce,
        now=_now_utc(),
        validate_next_path=_validated_post_otp_path,
    )


def _google_correlation_id() -> str:
    value = _request_id_value()
    return value if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value) else "invalid"


def _link_google_account(
    claims: Dict[str, Any],
    *,
    intent: str,
    terms_accepted: bool = False,
    link_user_id: str | None,
    link_tenant_id: str | None,
    invitation_token_digest: str | None = None,
) -> GoogleSignIn:
    return link_google_account(
        SessionLocal,
        claims,
        now=_now_utc(),
        user_agent=request.headers.get("User-Agent"),
        ip_address=get_client_ip(request),
        location_info=_trusted_location_from_request(),
        intent=intent,
        terms_accepted=terms_accepted,
        link_user_id=link_user_id,
        link_tenant_id=link_tenant_id,
        invitation_token_digest=invitation_token_digest,
        correlation_id=_google_correlation_id(),
    )


def _google_sign_in_response(sign_in: GoogleSignIn, next_path: str) -> Response:
    account = sign_in.account
    session_id = sign_in.session_id
    device_id = sign_in.device_id
    user_agent = sign_in.user_agent
    ip_address = sign_in.ip_address
    roles = list(account.roles or []) or ["auditor"]
    attributes = dict(account.attributes or {})
    organization_id = str(attributes.get("organization_id") or "").strip() or None
    onboarding_completed = bool(attributes.get("onboarding_completed", False))
    try:
        access_token = AuthRBAC.generate_token(
            user_id=account.id,
            username=account.username,
            tenant_id=account.tenant_id,
            roles=roles,
            session_id=session_id,
            organization_id=organization_id,
            email_verified=True,
            onboarding_completed=onboarding_completed,
        )
        refresh_token = AuthRBAC.generate_refresh_token(
            user_id=account.id,
            username=account.username,
            tenant_id=account.tenant_id,
            roles=roles,
            session_id=session_id,
            organization_id=organization_id,
            device_id=device_id,
            user_agent=user_agent,
            ip_address=ip_address,
            email_verified=True,
            onboarding_completed=onboarding_completed,
        )
    except Exception as exc:
        try:
            AuthRBAC.revoke_session_tokens(session_id, reason="Google session token issuance failed")
        except Exception:
            logger.error("Google session token cleanup failed (user_id=%s).", account.id)
        cleanup_session = SessionLocal()
        try:
            stored_session = cleanup_session.get(UserSession, session_id)
            if stored_session is not None:
                stored_session.active = False
                stored_session.state = "REVOKED"
                stored_session.revoked_at = _now_utc()
                cleanup_session.commit()
        except SQLAlchemyError:
            cleanup_session.rollback()
            logger.error("Google session record cleanup failed (user_id=%s).", account.id)
        finally:
            cleanup_session.close()
        logger.error("Google session token issuance failed (user_id=%s, error_type=%s).", account.id, type(exc).__name__)
        raise
    if sign_in.welcome_required:
        _send_welcome_email_once(account)
    _send_login_detected_alert(account, session_id)
    _authentication_audit(
        account.tenant_id,
        "login.succeeded",
        "success",
        user_id=account.id,
        identifier=account.email,
        reason="google_oidc",
        authentication_method="google_oidc",
    )
    destination = "/onboarding" if not onboarding_completed else next_path
    response = redirect(
        app_redirect_url(destination),
        code=302,
    )
    _set_auth_refresh_cookie(response, refresh_token)
    _set_auth_session_cookie(response, access_token)
    return _clear_google_oauth_cookie(response)


def _start_google_auth(
    intent: str,
    *,
    terms_accepted: bool = False,
    link_user_id: str | None = None,
    link_tenant_id: str | None = None,
    invitation_token_digest: str | None = None,
    json_response: bool = False,
):
    try:
        validate_google_oidc_environment(required=True)
        client_id = required_env("GOOGLE_CLIENT_ID").strip()
        redirect_uri = required_env("GOOGLE_REDIRECT_URI").strip()
    except RuntimeError:
        if json_response:
            return _google_error_response("GOOGLE_NOT_CONFIGURED", 503)
        return _clear_google_oauth_cookie(_google_login_redirect("google_not_configured"))

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    request_payload = request.get_json(silent=True) if request.method == "POST" else None
    requested_next = request_payload.get("next") if isinstance(request_payload, dict) else request.args.get("next")
    next_path = _validated_post_otp_path(requested_next) or "/dashboard"
    now = _now_utc()
    session = SessionLocal()
    try:
        create_oauth_state(
            SessionLocal,
            state=state,
            nonce=nonce,
            next_path=next_path,
            now=now,
            ttl=timedelta(seconds=_GOOGLE_OAUTH_TTL_SECONDS),
            code_verifier=code_verifier,
            intent=intent,
            link_user_id=link_user_id,
            link_tenant_id=link_tenant_id,
            invitation_token_digest=invitation_token_digest,
        )
    except SQLAlchemyError:
        session.rollback()
        logger.error("Google OAuth could not initialize its one-use state.")
        if json_response:
            return _google_error_response("OAUTH_STATE_UNAVAILABLE", 503)
        return _clear_google_oauth_cookie(_google_login_redirect("oauth_error"))
    finally:
        session.close()

    authorization_url = "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    response = redirect(authorization_url, code=302)
    response.set_cookie(
        _GOOGLE_OAUTH_COOKIE,
        _google_oauth_serializer().dumps({
            "state": state,
            "nonce": nonce,
            "terms_accepted": bool(terms_accepted),
        }),
        **_google_callback_cookie_options(),
    )
    if json_response:
        api_response = jsonify({"authorization_url": authorization_url})
        for cookie_header in response.headers.getlist("Set-Cookie"):
            api_response.headers.add("Set-Cookie", cookie_header)
        return _google_no_store_response(api_response)
    return _google_no_store_response(response)


@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="google_oauth_start", fail_closed=True)
def google_auth_start():
    payload = request.get_json(silent=True) if request.method == "POST" else None
    if request.method == "POST" and not isinstance(payload, dict):
        return jsonify({"error": "invalid_request", "message": "A valid JSON object is required."}), 400
    source = payload if isinstance(payload, dict) else request.args
    intent = str(source.get("intent", "login")).strip().lower()
    if intent not in {"login", "register"}:
        return _google_callback_error("OAUTH_STATE_INVALID")
    terms_accepted = source.get("terms_accepted")
    if isinstance(terms_accepted, str):
        terms_accepted = terms_accepted.strip().lower() in {"1", "true", "yes", "on"}
    terms_accepted = terms_accepted is True
    if intent == "register" and not terms_accepted:
        return jsonify({
            "error": "TERMS_ACCEPTANCE_REQUIRED",
            "code": "TERMS_ACCEPTANCE_REQUIRED",
            "message": "Accept the Terms and Privacy Notice before creating an account.",
        }), 400
    if intent == "register" and not allow_legacy_registration_in_test_context() and not source.get("invitation_token"):
        return jsonify({
            "error": "invitation_required",
            "message": "Request organization access and use the invitation sent after approval.",
        }), 403
    invitation_token_digest = None
    invitation_token = str(source.get("invitation_token") or "").strip()
    if invitation_token:
        if intent != "register" or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", invitation_token):
            return jsonify({"error": "invalid_invitation", "message": "This invitation is invalid or expired."}), 400
        invitation_token_digest = hashlib.sha256(invitation_token.encode("utf-8")).hexdigest()
    return _start_google_auth(
        intent,
        terms_accepted=terms_accepted,
        invitation_token_digest=invitation_token_digest,
        json_response=request.method == "POST",
    )


@require_auth()
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="google_oauth_link_start", fail_closed=True)
def google_auth_link_start():
    user = getattr(g, "user", None)
    if not user or getattr(user, "principal_type", "user") != "user":
        return jsonify({"error": "ACCOUNT_NOT_FOUND", "code": "ACCOUNT_NOT_FOUND"}), 403
    return _start_google_auth(
        "link",
        link_user_id=str(user.user_id),
        link_tenant_id=str(user.tenant_id),
        json_response=True,
    )


def google_auth_callback():
    cookie_value = request.cookies.get(_GOOGLE_OAUTH_COOKIE, "")
    returned_state = request.args.get("state", "")
    if not cookie_value or not returned_state:
        return _google_error_response("missing_state", 400)
    try:
        cookie_data = _google_oauth_serializer().loads(
            cookie_value,
            max_age=_GOOGLE_OAUTH_TTL_SECONDS,
        )
    except (BadSignature, SignatureExpired, TypeError):
        return _google_callback_error("OAUTH_STATE_INVALID")
    if (
        not isinstance(cookie_data, dict)
        or not isinstance(cookie_data.get("state"), str)
        or not isinstance(cookie_data.get("nonce"), str)
        or not returned_state
        or not hmac.compare_digest(cookie_data["state"], returned_state)
    ):
        return _google_callback_error("OAUTH_STATE_INVALID")

    try:
        oauth_context = _consume_google_oauth_state(returned_state, cookie_data["nonce"])
    except GoogleOIDCError as exc:
        return _google_callback_error(exc.code)
    if oauth_context is None:
        return _google_callback_error("OAUTH_STATE_INVALID")
    next_path = oauth_context.next_path

    provider_error = request.args.get("error")
    if provider_error:
        code = "OAUTH_CANCELLED" if provider_error == "access_denied" else "OAUTH_PROVIDER_UNAVAILABLE"
        return _google_callback_error(code, oauth_context.intent)

    code = request.args.get("code", "")
    if not code or len(code) > 4096:
        return _google_callback_error("OAUTH_TOKEN_INVALID", oauth_context.intent)
    try:
        client_id = required_env("GOOGLE_CLIENT_ID").strip()
        client_secret = required_env("GOOGLE_CLIENT_SECRET").strip()
        redirect_uri = required_env("GOOGLE_REDIRECT_URI").strip()
    except RuntimeError:
        return _google_callback_error("OAUTH_PROVIDER_UNAVAILABLE", oauth_context.intent)

    try:
        id_token = exchange_code_for_id_token(
            code,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            code_verifier=oauth_context.code_verifier,
            post=requests.post,
        )
    except GoogleOIDCError as exc:
        logger.warning(
            "auth.google.failure event=%s correlation_id=%s",
            exc.code,
            _google_correlation_id(),
        )
        return _google_callback_error(exc.code, oauth_context.intent)
    try:
        claims = _google_userinfo_from_id_token(id_token, client_id)
    except GoogleOIDCError as exc:
        logger.warning(
            "auth.google.failure event=%s correlation_id=%s",
            exc.code,
            _google_correlation_id(),
        )
        return _google_callback_error(exc.code, oauth_context.intent)
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not hmac.compare_digest(nonce, cookie_data["nonce"]):
        return _google_callback_error("OAUTH_NONCE_INVALID", oauth_context.intent)
    try:
        email = str(claims["email"]).strip().lower()
        claims["email"] = email
        sign_in = _link_google_account(
            claims,
            intent=oauth_context.intent,
            terms_accepted=cookie_data.get("terms_accepted") is True,
            link_user_id=oauth_context.link_user_id,
            link_tenant_id=oauth_context.link_tenant_id,
            invitation_token_digest=oauth_context.invitation_token_digest,
        )
    except GoogleOIDCError as exc:
        if oauth_context.intent == "login":
            failed_account = _get_unique_login_account_by_email(email)
            _authentication_audit(
                failed_account.tenant_id if failed_account is not None else "default",
                "login.failed",
                "denied",
                user_id=failed_account.id if failed_account is not None else None,
                identifier=email,
                reason=exc.code.lower(),
                authentication_method="google_oidc",
            )
        logger.warning(
            "auth.google.failure event=%s correlation_id=%s",
            exc.code,
            _google_correlation_id(),
        )
        return _google_callback_error(exc.code, oauth_context.intent)

    if sign_in.mfa_required:
        return _google_email_mfa_redirect(
            sign_in.account,
            next_path,
            device_id=sign_in.device_id,
            welcome_required=sign_in.welcome_required,
        )

    try:
        return _google_sign_in_response(sign_in, next_path)
    except (AuthenticationUnavailable, SQLAlchemyError, ValueError):
        logger.error("Google OIDC session could not be issued.")
        return _google_callback_error("AUTH_SESSION_CREATION_FAILED", oauth_context.intent)


for _google_start_rule, _google_start_endpoint in (
    ("/auth/google", "google_auth_start"),
    ("/api/auth/google", "google_auth_start_api"),
    ("/api/v1/auth/google", "google_auth_start_v1"),
):
    _idempotent_route(
        _google_start_rule,
        methods=["GET", "POST"],
        endpoint=_google_start_endpoint,
    )(google_auth_start)

for _google_link_rule, _google_link_endpoint in (
    ("/auth/google/link", "google_auth_link_start"),
    ("/api/auth/google/link", "google_auth_link_start_api"),
    ("/api/v1/auth/google/link", "google_auth_link_start_v1"),
):
    _idempotent_route(
        _google_link_rule,
        methods=["POST"],
        endpoint=_google_link_endpoint,
    )(google_auth_link_start)

for _google_callback_rule, _google_callback_endpoint in (
    ("/auth/google/callback", "google_auth_callback"),
    ("/api/auth/google/callback", "google_auth_callback_api"),
    ("/api/v1/auth/google/callback", "google_auth_callback_v1"),
):
    _idempotent_route(
        _google_callback_rule,
        methods=["GET"],
        endpoint=_google_callback_endpoint,
    )(google_auth_callback)


@_idempotent_route("/auth/users", methods=["GET"])
@require_auth("manage:users")
def list_users():
    """List persisted users for the current tenant."""
    session = SessionLocal()
    try:
        users = session.query(UserAccount).filter(UserAccount.tenant_id == get_current_user().tenant_id).all()
        return _api_success({
            "users": [{
                "user_id": row.id,
                "username": row.username,
                "tenant_id": row.tenant_id,
                "email": row.email,
                "roles": row.roles,
                "mfa_enabled": row.mfa_enabled,
                "status": row.status,
            } for row in users]}, 200)
    finally:
        session.close()


def _iam_tenant_id() -> str:
    current_user = get_current_user()
    if current_user is None or not current_user.tenant_id:
        raise AuthenticationUnavailable("Tenant identity is unavailable")
    return str(current_user.tenant_id)


def _iam_secret_hash(secret: str) -> str:
    return hmac.new(os.getenv("JWT_SECRET_KEY", "").encode("utf-8"), secret.encode("utf-8"), hashlib.sha256).hexdigest()


def _audit_iam_mutation(session, tenant_id: str, action: str, resource_type: str, resource_id: str, details=None) -> None:
    current_user = get_current_user()
    actor = current_user.user_id if current_user is not None else "system"
    audit_details = dict(details or {})
    audit_details.setdefault("reason", f"IAM action completed: {action}.")
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            actor_id=actor if current_user is not None else None,
            actor_type="user" if current_user is not None else "system",
            category="security",
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request.headers.get("X-Request-ID", "").strip()[:128] or None,
            details=audit_details,
        ),
    )


@_idempotent_route("/auth/client-token", methods=["POST"])
@rate_limit(max_requests_per_minute=10, tokens_per_request=1, endpoint_name="auth_client_token", fail_closed=True)
def issue_machine_access_token():
    """Exchange an issued service or confidential API-client secret for a short-lived token."""
    data = request.get_json(silent=True) or {}
    tenant_id = str(data.get("tenant_id") or "").strip()
    client_id = str(data.get("client_id") or "").strip()
    client_secret = data.get("client_secret")
    if not tenant_id or not client_id or not isinstance(client_secret, str) or not client_secret:
        return _api_error("invalid_client", "Client authentication failed.", 401)

    session = SessionLocal()
    try:
        service = None
        client = session.query(ApiClientIdentity).filter_by(
            tenant_id=tenant_id,
            client_identifier=client_id,
            status="active",
        ).first()
        if client is not None:
            attributes = dict(client.attributes or {})
            valid_secret = hmac.compare_digest(
                str(attributes.get("client_secret_hash") or ""),
                _iam_secret_hash(client_secret),
            )
            if not valid_secret or client.client_type == "public":
                client = None
            else:
                scopes = list(client.scopes or [])
                version = int(attributes.get("authorization_version", 1))
                if client.service_identity_id:
                    service = session.query(ServiceIdentity).filter_by(
                        id=client.service_identity_id,
                        tenant_id=tenant_id,
                        status="active",
                    ).first()
                    if service is None:
                        client = None
                    else:
                        scopes = sorted(set(scopes).intersection(service.scopes or []))
        else:
            service = session.query(ServiceIdentity).filter_by(
                id=client_id,
                tenant_id=tenant_id,
                status="active",
            ).first()
            attributes = dict(service.attributes or {}) if service is not None else {}
            valid_secret = service is not None and hmac.compare_digest(
                str(attributes.get("credential_hash") or ""),
                _iam_secret_hash(client_secret),
            )
            if not valid_secret:
                service = None
                scopes = []
                version = 0
            else:
                scopes = list(service.scopes or [])
                version = int(service.authorization_version)

        principal_type = "api_client" if client is not None else "service"
        principal = client or service
        if principal is None:
            _authentication_audit(tenant_id, "machine.login.failed", "failure", identifier=client_id, reason="invalid_client")
            return _api_error("invalid_client", "Client authentication failed.", 401)

        try:
            granted_scopes = AuthRBAC.normalize_machine_scopes(scopes)
            requested = data.get("scopes")
            if requested is None and data.get("scope") is not None:
                requested = data["scope"].split() if isinstance(data["scope"], str) else data["scope"]
            requested_scopes = granted_scopes if requested is None else AuthRBAC.normalize_machine_scopes(requested)
        except (TypeError, ValueError):
            return _api_error("invalid_scope", "Requested scopes are invalid.", 400)
        if not set(requested_scopes).issubset(granted_scopes):
            return _api_error("invalid_scope", "Requested scopes exceed the client grant.", 400)

        access_token = AuthRBAC.generate_machine_access_token(
            principal_id=principal.id,
            principal_type=principal_type,
            tenant_id=tenant_id,
            authorization_version=version,
            scopes=requested_scopes,
        )
        _authentication_audit(
            tenant_id,
            "machine.login.succeeded",
            "success",
            user_id=principal.id,
            identifier=client_id,
            reason=principal_type,
        )
        return _api_success({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
            "scope": requested_scopes,
        }, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/identity", methods=["GET"])
@require_auth()
def iam_current_identity():
    """Return the canonical platform, tenant, user, and granted identity context."""
    current_user = get_current_user()
    session = SessionLocal()
    try:
        tenant = session.query(TenantRecord).filter_by(tenant_id=current_user.tenant_id).first()
        return _api_success({
            "platform": {"id": tenant.platform_id, "status": "active"} if tenant else None,
            "tenant": {
                "id": tenant.tenant_id,
                "name": tenant.name,
                "slug": tenant.slug,
                "status": tenant.status,
                "residency_region": tenant.residency_region,
            } if tenant else {"id": current_user.tenant_id, "status": "legacy"},
            "subject": {
                "type": "user",
                "id": current_user.user_id,
                "username": current_user.username,
                "roles": current_user.roles,
                "permissions": current_user.permissions,
            },
        }, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/password-policy", methods=["GET", "PUT"])
@require_auth("manage:settings")
@require_privileged_operation_mfa
def iam_password_policy():
    """Read or configure a tenant-scoped password expiration policy."""
    current_user = get_current_user()
    tenant_id = _iam_tenant_id()
    data = request.get_json(silent=True) or {}
    scope_type = str(data.get("scope_type") or "tenant").strip()
    scope_id = str(data.get("scope_id") or tenant_id).strip()
    if scope_type not in {"tenant", "organization", "platform"}:
        return _api_error("invalid_scope", "scope_type must be tenant, organization, or platform.", 400)
    if scope_type == "tenant":
        scope_id = tenant_id
    elif scope_type == "platform":
        if (
            not AuthRBAC.has_role(current_user, "super-admin")
            or not AuthRBAC.check_permission(current_user, "manage:all_tenants")
        ):
            return _api_error("permission_denied", "Platform policy requires platform-level authority.", 403)
    else:
        with SessionLocal() as check_session:
            if check_session.query(Organization).filter_by(id=scope_id, tenant_id=tenant_id).first() is None:
                return _api_error("resource_not_found", "Organization not found for this tenant.", 404)

    session = SessionLocal()
    try:
        policy = session.query(PasswordPolicy).filter_by(scope_type=scope_type, scope_id=scope_id).first()
        if request.method == "GET":
            if policy is None:
                return _api_success(_password_policy_for_account(
                    session.query(UserAccount).filter_by(id=current_user.user_id, tenant_id=tenant_id).first() or UserAccount(id=current_user.user_id, tenant_id=tenant_id, roles=current_user.roles, attributes={}),
                ), 200)
            return _api_success({
                "scope_type": policy.scope_type,
                "scope_id": policy.scope_id,
                "enabled": policy.enabled,
                "max_age_days": policy.max_age_days,
                "privileged_max_age_days": policy.privileged_max_age_days,
                "notify_before_days": policy.notify_before_days,
                "force_change": policy.force_change,
                "emergency_rotation_at": policy.emergency_rotation_at.isoformat() if policy.emergency_rotation_at else None,
            }, 200)

        def _int_value(name: str, default: Optional[int] = None) -> Optional[int]:
            value = data.get(name, default)
            if value is None:
                return None
            try:
                parsed = int(value)
            except (TypeError, ValueError):
                raise ValueError(name)
            if not 0 <= parsed <= 3650:
                raise ValueError(name)
            return parsed

        try:
            max_age_days = _int_value("max_age_days")
            privileged_max_age_days = _int_value("privileged_max_age_days")
            notify_before_days = _int_value("notify_before_days", 14)
        except ValueError as exc:
            return _api_error("invalid_policy", f"Invalid password policy field: {exc.args[0]}.", 400)
        if max_age_days is not None and notify_before_days is not None and notify_before_days > max_age_days:
            return _api_error("invalid_policy", "notify_before_days cannot exceed max_age_days.", 400)
        if policy is None:
            policy = PasswordPolicy(policy_id=f"pwdpol_{uuid.uuid4().hex[:16]}", scope_type=scope_type, scope_id=scope_id, tenant_id=None if scope_type == "platform" else tenant_id)
            session.add(policy)
        policy.enabled = bool(data.get("enabled", policy.enabled if policy.enabled is not None else True))
        policy.max_age_days = max_age_days
        policy.privileged_max_age_days = privileged_max_age_days
        policy.notify_before_days = notify_before_days if notify_before_days is not None else 14
        policy.force_change = bool(data.get("force_change", policy.force_change if policy.force_change is not None else True))
        policy.updated_at = _now_utc()
        session.commit()
        return _api_success({"scope_type": policy.scope_type, "scope_id": policy.scope_id, "enabled": policy.enabled, "max_age_days": policy.max_age_days, "privileged_max_age_days": policy.privileged_max_age_days, "notify_before_days": policy.notify_before_days, "force_change": policy.force_change}, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/platforms", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def create_iam_platform():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    slug = str(data.get("slug") or name).strip().lower()
    if not name or not slug:
        return _api_error("invalid_request", "name and slug are required.", 400)
    session = SessionLocal()
    try:
        if session.query(PlatformIdentity).filter_by(slug=slug).first() is not None:
            return _api_error("already_exists", "Platform slug already exists.", 409)
        record = PlatformIdentity(id=f"platform_{uuid.uuid4().hex[:12]}", name=name, slug=slug, attributes=data.get("attributes") or {})
        session.add(record)
        session.commit()
        return _api_success({"id": record.id, "name": record.name, "slug": record.slug, "status": record.status}, 201)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/tenants", methods=["POST"])
@require_auth("manage:all_tenants")
@require_privileged_operation_mfa
def create_iam_tenant():
    data = request.get_json(silent=True) or {}
    platform_id = str(data.get("platform_id") or "").strip()
    name = str(data.get("name") or "").strip()
    slug = str(data.get("slug") or name).strip().lower()
    tenant_id = str(data.get("tenant_id") or "").strip()
    if not platform_id or not name or not slug:
        return _api_error("invalid_request", "platform_id, name, and slug are required.", 400)
    session = SessionLocal()
    try:
        if session.get(PlatformIdentity, platform_id) is None:
            return _api_error("resource_not_found", "Platform not found.", 404)
        if not tenant_id:
            tenant_id = new_account_tenant_id(session)
        if session.get(TenantRecord, tenant_id) is not None:
            return _api_error("already_exists", "Tenant already exists.", 409)
        record = TenantRecord(
            tenant_id=tenant_id,
            platform_id=platform_id,
            name=name,
            slug=slug,
            owner_user_id=data.get("owner_user_id"),
            residency_region=data.get("residency_region") or "ke-central",
            status="active",
            attributes=data.get("attributes") or {},
        )
        session.add(record)
        _audit_iam_mutation(
            session, tenant_id, "iam_tenant.created", "tenant", record.tenant_id,
            {"platform_id": platform_id},
        )
        session.commit()
        return _api_success({"tenant_id": record.tenant_id, "platform_id": record.platform_id, "name": record.name, "status": record.status}, 201)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/service-identities", methods=["GET", "POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def iam_service_identities():
    tenant_id = _iam_tenant_id()
    session = SessionLocal()
    try:
        if request.method == "GET":
            records = session.query(ServiceIdentity).filter_by(tenant_id=tenant_id).all()
            return _api_success({"items": [{"id": row.id, "name": row.name, "identity_type": row.identity_type, "owner_user_id": row.owner_user_id, "status": row.status, "scopes": row.scopes} for row in records]}, 200)
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        if not name:
            return _api_error("invalid_request", "name is required.", 400)
        try:
            scopes = AuthRBAC.normalize_machine_scopes(data.get("scopes") or [])
        except (TypeError, ValueError):
            return _api_error("invalid_scope", "scopes must be valid resource:action permissions.", 400)
        if session.query(ServiceIdentity).filter_by(tenant_id=tenant_id, name=name).first() is not None:
            return _api_error("already_exists", "Service identity name already exists.", 409)
        identity_type = data.get("identity_type") or "service"
        if identity_type not in {"service", "workload", "machine"}:
            return _api_error("invalid_identity_type", "Unsupported service identity type.", 400)
        secret = f"svc_{secrets.token_urlsafe(32)}"
        record = ServiceIdentity(
            id=f"svc_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name=name,
            identity_type=identity_type,
            owner_user_id=data.get("owner_user_id") or get_current_user().user_id,
            scopes=scopes,
            attributes={"credential_hash": _iam_secret_hash(secret), "credential_prefix": secret[:12]},
        )
        session.add(record)
        _audit_iam_mutation(
            session, tenant_id, "service_identity.issued", "service_identity", record.id,
            {"identity_type": record.identity_type, "scopes": scopes},
        )
        session.commit()
        return _api_success({"id": record.id, "name": record.name, "identity_type": record.identity_type, "status": record.status, "scopes": record.scopes, "client_secret": secret}, 201)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/service-identities/<identity_id>", methods=["PATCH"])
@require_auth()
@require_resource_access("manage:users", "identity_id")
@require_privileged_operation_mfa
def update_iam_service_identity(identity_id: str):
    session = SessionLocal()
    try:
        record = session.query(ServiceIdentity).filter_by(id=identity_id, tenant_id=_iam_tenant_id()).first()
        if record is None:
            return _api_error("resource_not_found", "Service identity not found.", 404)
        status = (request.get_json(silent=True) or {}).get("status")
        if status not in {"active", "suspended", "revoked", "decommissioned"}:
            return _api_error("invalid_status", "Unsupported service identity status.", 400)
        record.status = status
        record.authorization_version += 1
        _audit_iam_mutation(
            session, record.tenant_id, "service_identity.status_changed", "service_identity", record.id,
            {"status": status},
        )
        session.commit()
        return _api_success({"id": record.id, "status": record.status}, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/service-identities/<identity_id>/rotate-secret", methods=["POST"])
@require_auth()
@require_resource_access("manage:users", "identity_id")
@require_privileged_operation_mfa
def rotate_iam_service_identity_secret(identity_id: str):
    session = SessionLocal()
    try:
        record = session.query(ServiceIdentity).filter_by(
            id=identity_id, tenant_id=_iam_tenant_id(), status="active"
        ).first()
        if record is None:
            return _api_error("resource_not_found", "Active service identity not found.", 404)
        secret = f"svc_{secrets.token_urlsafe(32)}"
        attributes = dict(record.attributes or {})
        attributes.update({
            "credential_hash": _iam_secret_hash(secret),
            "credential_prefix": secret[:12],
        })
        record.attributes = attributes
        record.authorization_version += 1
        _audit_iam_mutation(
            session, record.tenant_id, "service_identity.secret_rotated", "service_identity", record.id,
        )
        session.commit()
        return _api_success({"id": record.id, "client_secret": secret}, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/api-clients", methods=["GET", "POST"])
@require_auth("manage:api_keys")
@require_privileged_operation_mfa
def iam_api_clients():
    tenant_id = _iam_tenant_id()
    session = SessionLocal()
    try:
        if request.method == "GET":
            records = session.query(ApiClientIdentity).filter_by(tenant_id=tenant_id).all()
            return _api_success({"items": [{"id": row.id, "client_identifier": row.client_identifier, "name": row.name, "client_type": row.client_type, "status": row.status, "scopes": row.scopes} for row in records]}, 200)
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        client_identifier = str(data.get("client_identifier") or f"client_{secrets.token_urlsafe(12)}").strip()
        if not name:
            return _api_error("invalid_request", "name is required.", 400)
        if session.query(ApiClientIdentity).filter_by(tenant_id=tenant_id, client_identifier=client_identifier).first() is not None:
            return _api_error("already_exists", "API client identifier already exists.", 409)
        client_type = data.get("client_type") or "confidential"
        if client_type not in {"confidential", "service"}:
            return _api_error("invalid_client_type", "Only confidential and service clients may use client-secret authentication.", 400)
        service_identity_id = data.get("service_identity_id")
        if service_identity_id is not None and session.query(ServiceIdentity).filter_by(id=service_identity_id, tenant_id=tenant_id, status="active").first() is None:
            return _api_error("resource_not_found", "Service identity not found for this tenant.", 404)
        service = session.query(ServiceIdentity).filter_by(
            id=service_identity_id, tenant_id=tenant_id, status="active"
        ).first() if service_identity_id is not None else None
        try:
            scopes = AuthRBAC.normalize_machine_scopes(data.get("scopes") or [])
        except (TypeError, ValueError):
            return _api_error("invalid_scope", "scopes must be valid resource:action permissions.", 400)
        if service is not None and not set(scopes).issubset(AuthRBAC.normalize_machine_scopes(service.scopes or [])):
            return _api_error("invalid_scope", "API-client scopes exceed the linked service identity grant.", 400)
        secret = f"cli_{secrets.token_urlsafe(32)}"
        record = ApiClientIdentity(
            id=f"client_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            client_identifier=client_identifier,
            name=name,
            client_type=client_type,
            service_identity_id=service_identity_id,
            owner_user_id=get_current_user().user_id,
            scopes=scopes,
            redirect_uris=data.get("redirect_uris") or [],
            attributes={"client_secret_hash": _iam_secret_hash(secret), "client_secret_prefix": secret[:12], "authorization_version": 1},
        )
        session.add(record)
        _audit_iam_mutation(
            session, tenant_id, "api_client.issued", "api_client", record.id,
            {"client_type": record.client_type, "scopes": scopes},
        )
        session.commit()
        return _api_success({"id": record.id, "client_identifier": record.client_identifier, "name": record.name, "client_type": record.client_type, "status": record.status, "client_secret": secret}, 201)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/api-clients/<client_id>", methods=["PATCH"])
@require_auth()
@require_resource_access("manage:api_keys", "client_id")
@require_privileged_operation_mfa
def update_iam_api_client(client_id: str):
    data = request.get_json(silent=True) or {}
    status = data.get("status")
    if status not in {"active", "suspended", "revoked", "expired"}:
        return _api_error("invalid_status", "Unsupported API-client status.", 400)
    session = SessionLocal()
    try:
        record = session.query(ApiClientIdentity).filter_by(
            id=client_id, tenant_id=_iam_tenant_id()
        ).first()
        if record is None:
            return _api_error("resource_not_found", "API client not found.", 404)
        attributes = dict(record.attributes or {})
        attributes["authorization_version"] = int(attributes.get("authorization_version", 1)) + 1
        record.attributes = attributes
        record.status = status
        _audit_iam_mutation(
            session, record.tenant_id, "api_client.status_changed", "api_client", record.id,
            {"status": status},
        )
        session.commit()
        return _api_success({"id": record.id, "status": record.status}, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/api-clients/<client_id>/rotate-secret", methods=["POST"])
@require_auth()
@require_resource_access("manage:api_keys", "client_id")
@require_privileged_operation_mfa
def rotate_iam_api_client_secret(client_id: str):
    session = SessionLocal()
    try:
        record = session.query(ApiClientIdentity).filter_by(
            id=client_id, tenant_id=_iam_tenant_id(), status="active"
        ).first()
        if record is None:
            return _api_error("resource_not_found", "Active API client not found.", 404)
        secret = f"cli_{secrets.token_urlsafe(32)}"
        attributes = dict(record.attributes or {})
        attributes.update({
            "client_secret_hash": _iam_secret_hash(secret),
            "client_secret_prefix": secret[:12],
            "authorization_version": int(attributes.get("authorization_version", 1)) + 1,
        })
        record.attributes = attributes
        _audit_iam_mutation(
            session, record.tenant_id, "api_client.secret_rotated", "api_client", record.id,
        )
        session.commit()
        return _api_success({"id": record.id, "client_identifier": record.client_identifier, "client_secret": secret}, 200)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/external-identities", methods=["GET", "POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def iam_external_identities():
    tenant_id = _iam_tenant_id()
    session = SessionLocal()
    try:
        if request.method == "GET":
            records = session.query(ExternalIdentity).filter_by(tenant_id=tenant_id).all()
            return _api_success({"items": [{"id": row.id, "user_id": row.user_id, "provider_id": row.provider_id, "issuer": row.issuer, "subject": row.subject, "status": row.status, "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None} for row in records]}, 200)
        data = request.get_json(silent=True) or {}
        user_id = str(data.get("user_id") or "").strip()
        issuer = str(data.get("issuer") or "").strip()
        subject = str(data.get("subject") or "").strip()
        if not user_id or not issuer or not subject:
            return _api_error("invalid_request", "user_id, issuer, and subject are required.", 400)
        if session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first() is None:
            return _api_error("resource_not_found", "User does not belong to this tenant.", 404)
        if session.query(ExternalIdentity).filter_by(tenant_id=tenant_id, issuer=issuer, subject=subject).first() is not None:
            return _api_error("already_exists", "External identity is already linked.", 409)
        record = ExternalIdentity(
            id=f"ext_{uuid.uuid4().hex[:12]}", tenant_id=tenant_id, user_id=user_id,
            provider_id=data.get("provider_id"), issuer=issuer, subject=subject,
            email=data.get("email"), claims=data.get("claims") or {},
        )
        session.add(record)
        session.commit()
        return _api_success({"id": record.id, "user_id": record.user_id, "issuer": record.issuer, "subject": record.subject, "status": record.status}, 201)
    finally:
        session.close()


@_idempotent_route("/api/v1/iam/roles", methods=["POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def create_iam_role():
    return _api_error(
        "custom_roles_disabled",
        "Custom roles are disabled. Use Owner, Analyst, or Auditor access.",
        410,
    )


@_idempotent_route("/api/v1/iam/role-bindings", methods=["POST"])
@require_auth("manage:users")
@require_privileged_operation_mfa
def create_iam_role_binding():
    tenant_id = _iam_tenant_id()
    data = request.get_json(silent=True) or {}
    subject_type = str(data.get("subject_type") or "").strip()
    subject_id = str(data.get("subject_id") or "").strip()
    role_id = str(data.get("role_id") or "").strip()
    scope_type = str(data.get("scope_type") or "tenant").strip()
    scope_id = str(data.get("scope_id") or tenant_id).strip()
    if subject_type not in {"user", "service", "api_client"} or not subject_id or not role_id:
        return _api_error("invalid_request", "subject_type, subject_id, and role_id are required.", 400)
    if scope_type not in {"tenant", "organization", "team", "resource"} or not scope_id:
        return _api_error("invalid_scope", "scope_type and scope_id are invalid.", 400)
    if scope_type == "tenant" and scope_id != tenant_id:
        return _api_error("invalid_scope", "Tenant role bindings must use the current tenant scope.", 400)
    session = SessionLocal()
    try:
        role = session.query(IAMRole).filter_by(id=role_id, tenant_id=tenant_id, status="active").first()
        if role is None or not role.managed or role.name not in {
            f"builtin:{canonical_role}"
            for canonical_role in AuthRBAC.ROLE_PERMISSIONS
            if canonical_role != "super-admin"
        }:
            return _api_error("resource_not_found", "Role not found for this tenant.", 404)
        if scope_type == "organization" and session.query(Organization).filter_by(
            id=scope_id, tenant_id=tenant_id
        ).first() is None:
            return _api_error("resource_not_found", "Organization scope not found for this tenant.", 404)
        if scope_type == "team" and session.query(Team).filter_by(
            id=scope_id, tenant_id=tenant_id
        ).first() is None:
            return _api_error("resource_not_found", "Team scope not found for this tenant.", 404)
        subject_models = {"user": UserAccount, "service": ServiceIdentity, "api_client": ApiClientIdentity}
        subject = session.query(subject_models[subject_type]).filter_by(id=subject_id, tenant_id=tenant_id).first()
        if subject is None:
            return _api_error("resource_not_found", "Subject not found for this tenant.", 404)
        binding = IAMRoleBinding(id=f"binding_{uuid.uuid4().hex[:12]}", tenant_id=tenant_id, subject_type=subject_type, subject_id=subject_id, role_id=role_id, scope_type=scope_type, scope_id=scope_id, granted_by=get_current_user().user_id)
        session.add(binding)
        _audit_iam_mutation(
            session, tenant_id, "iam_role_binding.created", "iam_role_binding", binding.id,
            {"subject_type": subject_type, "subject_id": subject_id, "role_id": role_id, "scope_type": scope_type, "scope_id": scope_id},
        )
        session.commit()
        return _api_success({"id": binding.id, "tenant_id": binding.tenant_id, "subject_type": binding.subject_type, "subject_id": binding.subject_id, "role_id": binding.role_id, "scope_type": binding.scope_type, "scope_id": binding.scope_id, "status": binding.status}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/api-keys", methods=["GET"])
@require_auth("manage:api_keys")
def list_tenant_api_keys_route():
    """List safe API-key metadata; the one-time secret and stored hash are never returned."""
    user = get_current_user()
    page = request.args.get("page", "1")
    per_page = request.args.get("per_page", "25")
    try:
        page_number = int(page)
        page_size = int(per_page)
    except (TypeError, ValueError):
        return _api_error("invalid_pagination", "page and per_page must be integers.", 400)
    if not 1 <= page_number <= 1_000_000 or not 1 <= page_size <= 100:
        return _api_error("invalid_pagination", "page must be positive and per_page must be between 1 and 100.", 400)

    session = SessionLocal()
    try:
        query = session.query(ApiKeyRecord).filter_by(tenant_id=user.tenant_id)
        total = query.count()
        rows = query.order_by(ApiKeyRecord.created_at.desc(), ApiKeyRecord.id.asc()).offset(
            (page_number - 1) * page_size
        ).limit(page_size).all()
        return _api_success({
            "items": [{
                "id": row.id,
                "key_prefix": row.key_prefix,
                "role": row.role,
                "scopes": row.scopes or [],
                "active": row.active,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
            } for row in rows],
            "page": page_number,
            "per_page": page_size,
            "total": total,
        }, 200)
    finally:
        session.close()


@_idempotent_route("/auth/api-keys", methods=["POST"])
@require_auth("manage:api_keys")
@require_privileged_operation_mfa
def issue_api_key_route():
    """Issue a tenant-scoped API key."""
    data = request.json or {}
    tenant_id = data.get("tenant_id") or get_current_user().tenant_id
    if tenant_id != get_current_user().tenant_id:
        return _api_success({"error": "tenant_access_denied"}, 403)
    role = AuthRBAC.normalize_role_name(data.get("role") or "auditor")
    if role is None or role == "super-admin":
        return _api_success({"error": "invalid_role"}, 400)
    key_value = f"pk_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(key_value.encode("utf-8")).hexdigest()
    scopes = data.get("scopes")
    if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
        return _api_success({"error": "invalid_scopes"}, 400)
    try:
        scopes = AuthRBAC.normalize_machine_scopes(scopes)
    except (TypeError, ValueError):
        return _api_success({"error": "invalid_scopes"}, 400)
    expires_at = None
    if data.get("expires_in_days") is not None:
        try:
            expires_in_days = int(data["expires_in_days"])
        except (TypeError, ValueError):
            return _api_success({"error": "invalid_expiry"}, 400)
        if not 1 <= expires_in_days <= 3650:
            return _api_success({"error": "invalid_expiry"}, 400)
        expires_at = datetime.now(timezone.utc) + timedelta(days=expires_in_days)
    session = SessionLocal()
    try:
        record = ApiKeyRecord(
            id=f"key_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            key_hash=key_hash,
            key_prefix=key_value[:16],
            role=role,
            scopes=scopes,
            expires_at=expires_at,
            api_metadata=data.get("metadata") or {},
            active=True,
        )
        session.add(record)
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=get_current_user().user_id,
            action="api_key.issued",
            category="authentication",
            resource_type="api_key",
            resource_id=record.id,
            details={"scopes": scopes, "expires_at": expires_at.isoformat() if expires_at else None},
        ))
        session.commit()
        _send_credentials_changed_alert(
            get_current_user().user_id,
            tenant_id,
            record.id,
            "API key",
        )
        return _api_success({"api_key": key_value, "tenant_id": tenant_id, "role": record.role, "scopes": scopes, "expires_at": expires_at.isoformat() if expires_at else None}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/api-keys/<key_id>/revoke", methods=["POST"])
@require_auth()
@require_resource_access("manage:api_keys", "key_id")
@require_privileged_operation_mfa
def revoke_api_key_route(key_id: str):
    """Revoke a tenant-scoped machine credential."""
    session = SessionLocal()
    try:
        record = session.query(ApiKeyRecord).filter(
            ApiKeyRecord.id == key_id,
            ApiKeyRecord.tenant_id == get_current_user().tenant_id,
        ).first()
        if record is None:
            return _api_success({"error": "not_found"}, 404)
        record.active = False
        record.revoked_at = datetime.now(timezone.utc)
        session.add(ActionAuditEntry(
            tenant_id=record.tenant_id,
            actor=get_current_user().user_id,
            action="api_key.revoked",
            category="authentication",
            resource_type="api_key",
            resource_id=record.id,
            details={},
        ))
        session.commit()
        _send_credentials_changed_alert(
            get_current_user().user_id,
            record.tenant_id,
            record.id,
            "API key",
        )
        return _api_success({"id": record.id, "status": "revoked"}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/api-keys/<key_id>/rotate", methods=["POST"])
@require_auth()
@require_resource_access("manage:api_keys", "key_id")
@require_privileged_operation_mfa
def rotate_api_key_route(key_id: str):
    """Revoke an existing key and issue a replacement in one transaction."""
    session = SessionLocal()
    try:
        current_user = get_current_user()
        old_record = session.query(ApiKeyRecord).filter(
            ApiKeyRecord.id == key_id,
            ApiKeyRecord.tenant_id == current_user.tenant_id,
            ApiKeyRecord.active.is_(True),
        ).first()
        if old_record is None:
            return _api_success({"error": "not_found"}, 404)
        replacement_value = f"pk_{secrets.token_urlsafe(32)}"
        replacement = ApiKeyRecord(
            id=f"key_{uuid.uuid4().hex[:12]}",
            tenant_id=old_record.tenant_id,
            key_hash=hashlib.sha256(replacement_value.encode("utf-8")).hexdigest(),
            key_prefix=replacement_value[:16],
            role=old_record.role,
            scopes=old_record.scopes or [],
            expires_at=old_record.expires_at,
            api_metadata=old_record.api_metadata or {},
            rotated_from_id=old_record.id,
            active=True,
        )
        old_record.active = False
        old_record.revoked_at = datetime.now(timezone.utc)
        session.add(replacement)
        session.add(ActionAuditEntry(
            tenant_id=old_record.tenant_id,
            actor=current_user.user_id,
            action="api_key.rotated",
            category="authentication",
            resource_type="api_key",
            resource_id=replacement.id,
            details={"rotated_from_id": old_record.id},
        ))
        session.commit()
        _send_credentials_changed_alert(
            current_user.user_id,
            current_user.tenant_id,
            replacement.id,
            "API key",
        )
        return _api_success({
            "api_key": replacement_value,
            "id": replacement.id,
            "rotated_from_id": old_record.id,
            "expires_at": replacement.expires_at.isoformat() if replacement.expires_at else None,
        }, 201)
    finally:
        session.close()


def _store_mfa_recovery_codes(session, tenant_id: str, user_id: str, hashes: List[str]) -> None:
    now = _now_utc()
    session.query(MFARecovery).filter_by(
        tenant_id=tenant_id,
        user_id=user_id,
        used_at=None,
    ).update({MFARecovery.used_at: now}, synchronize_session=False)
    for code_hash in hashes:
        session.add(MFARecovery(
            id=f"mfa_recovery_{uuid.uuid4().hex}",
            tenant_id=tenant_id,
            user_id=user_id,
            code_hash=code_hash,
            created_at=now,
        ))


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _webauthn_settings() -> tuple[str, str, str]:
    """Resolve a single explicit WebAuthn origin and a compatible RP ID."""
    production = _is_production_environment()
    origin = os.getenv("PESAGUARD_WEBAUTHN_ORIGIN", "").strip().rstrip("/")
    if not origin and not production:
        origin = request.host_url.rstrip("/")
    if not origin:
        raise ValueError("PESAGUARD_WEBAUTHN_ORIGIN must be configured in production")
    parsed_origin = urlparse(origin)
    if parsed_origin.scheme not in {"https", "http"} or not parsed_origin.hostname or parsed_origin.path:
        raise ValueError("WebAuthn origin must be an absolute origin without a path")
    if production and parsed_origin.scheme != "https":
        raise ValueError("WebAuthn origin must use HTTPS in production")
    rp_id = os.getenv("PESAGUARD_WEBAUTHN_RP_ID", "").strip().lower() or parsed_origin.hostname.lower()
    if parsed_origin.hostname.lower() != rp_id and not parsed_origin.hostname.lower().endswith(f".{rp_id}"):
        raise ValueError("WebAuthn RP ID must be the origin host or one of its parent domains")
    rp_name = os.getenv("PESAGUARD_WEBAUTHN_RP_NAME", "PesaGuard").strip()[:64] or "PesaGuard"
    return rp_id, rp_name, origin


def _mfa_factor_view(factor: MFAFactor) -> Dict[str, Any]:
    return {
        "factor_id": factor.id,
        "factor_type": factor.factor_type,
        "factor_kind": factor.factor_kind,
        "display_name": factor.display_name,
        "status": factor.status,
        "created_at": factor.created_at.isoformat() if factor.created_at else None,
        "confirmed_at": factor.confirmed_at.isoformat() if factor.confirmed_at else None,
        "last_used_at": factor.last_used_at.isoformat() if factor.last_used_at else None,
        "revoked_at": factor.revoked_at.isoformat() if factor.revoked_at else None,
    }


def _add_mfa_challenge(
    session,
    *,
    tenant_id: str,
    user_id: str,
    challenge_type: str,
    challenge: bytes,
    challenge_data: Optional[Dict[str, Any]] = None,
    factor_id: Optional[str] = None,
    expires_in: int = 300,
) -> MFAChallenge:
    challenge_id = f"mfa_challenge_{uuid.uuid4().hex}"
    record = MFAChallenge(
        id=challenge_id,
        user_id=user_id,
        tenant_id=tenant_id,
        code_hash=hashlib.sha256(challenge).hexdigest(),
        challenge_type=challenge_type,
        factor_id=factor_id,
        challenge_data={
            "challenge": _b64url_encode(challenge),
            **(challenge_data or {}),
        },
        status="pending",
        created_at=_now_utc(),
        expires_at=_now_utc() + timedelta(seconds=expires_in),
        attempts=0,
    )
    session.add(record)
    return record


def _webauthn_credentials(factors: List[MFAFactor]) -> List[PublicKeyCredentialDescriptor]:
    credentials = []
    for factor in factors:
        if factor.credential_id:
            try:
                credentials.append(PublicKeyCredentialDescriptor(id=base64url_to_bytes(factor.credential_id)))
            except (TypeError, ValueError):
                logger.error("Stored WebAuthn credential ID is invalid for factor %s", factor.id)
    return credentials


def _start_webauthn_assertion(
    session,
    *,
    tenant_id: str,
    user_id: str,
    factors: List[MFAFactor],
    challenge_type: str,
    challenge_data: Dict[str, Any],
    policy: Dict[str, Any],
) -> tuple[MFAChallenge, Dict[str, Any]]:
    rp_id, _, _ = _webauthn_settings()
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=_webauthn_credentials(factors),
        user_verification=(
            UserVerificationRequirement.REQUIRED
            if policy["require_user_verification"]
            else UserVerificationRequirement.PREFERRED
        ),
        timeout=policy["challenge_ttl_seconds"] * 1000,
    )
    challenge = _add_mfa_challenge(
        session,
        tenant_id=tenant_id,
        user_id=user_id,
        challenge_type=challenge_type,
        challenge=options.challenge,
        challenge_data=challenge_data,
        expires_in=policy["challenge_ttl_seconds"],
    )
    _record_mfa_event(
        session,
        tenant_id,
        user_id,
        "challenge.webauthn.created",
        "pending",
        challenge_id=challenge.id,
        details={"purpose": challenge_type},
    )
    return challenge, json.loads(options_to_json(options))


def _record_webauthn_failure(
    session,
    challenge: MFAChallenge,
    policy: Dict[str, Any],
    *,
    factor: Optional[MFAFactor] = None,
    event_type: str = "challenge.webauthn.verification_failed",
) -> None:
    challenge.attempts = int(challenge.attempts or 0) + 1
    if challenge.attempts >= policy["attempt_limit"]:
        challenge.status = "failed"
    if factor is not None:
        factor.failed_attempts = int(factor.failed_attempts or 0) + 1
        if factor.failed_attempts >= policy["attempt_limit"]:
            factor.status = "locked"
            factor.locked_until = _now_utc() + timedelta(seconds=policy["lockout_seconds"])
    _record_mfa_event(
        session,
        challenge.tenant_id,
        challenge.user_id,
        event_type,
        "denied",
        factor_id=factor.id if factor else challenge.factor_id,
        challenge_id=challenge.id,
        details={"attempts": challenge.attempts},
    )


def _verify_webauthn_credential(response: Any, expected_challenge: str, *, registration: bool, factor: Optional[MFAFactor] = None):
    rp_id, _, origin = _webauthn_settings()
    challenge = base64url_to_bytes(expected_challenge)
    if registration:
        return verify_registration_response(
            credential=response,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    if factor is None or not factor.credential_public_key:
        raise ValueError("WebAuthn credential is unavailable")
    return verify_authentication_response(
        credential=response,
        expected_challenge=challenge,
        expected_rp_id=rp_id,
        expected_origin=origin,
        credential_public_key=base64url_to_bytes(factor.credential_public_key),
        credential_current_sign_count=int(factor.sign_count or 0),
        require_user_verification=_mfa_policy_for_tenant(factor.tenant_id)["require_user_verification"],
    )


@_idempotent_route("/auth/mfa/webauthn/enroll/options", methods=["POST"])
@require_auth()
def begin_webauthn_enrollment_route():
    current_user = get_current_user()
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    if "webauthn" not in policy["allowed_factors"]:
        return _api_error("mfa_factor_not_allowed", "WebAuthn enrollment is disabled by tenant policy.", 403)
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if account is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        factors = session.query(MFAFactor).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="webauthn",
            status="active",
        ).all()
        try:
            rp_id, rp_name, _ = _webauthn_settings()
            options = generate_registration_options(
                rp_id=rp_id,
                rp_name=rp_name,
                user_id=hashlib.sha256(
                    f"{current_user.tenant_id}:{current_user.user_id}".encode("utf-8")
                ).digest(),
                user_name=str(account.email or account.username)[:255],
                user_display_name=str(account.username)[:255],
                exclude_credentials=_webauthn_credentials(factors),
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.REQUIRED,
                    require_resident_key=True,
                    user_verification=UserVerificationRequirement.REQUIRED,
                ),
                timeout=policy["challenge_ttl_seconds"] * 1000,
            )
        except (ValueError, RuntimeError) as exc:
            logger.warning("WebAuthn enrollment configuration rejected: %s", exc)
            return _api_error("webauthn_unavailable", "WebAuthn is not configured for this origin.", 503)
        challenge = _add_mfa_challenge(
            session,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            challenge_type="webauthn_registration",
            challenge=options.challenge,
            expires_in=policy["challenge_ttl_seconds"],
        )
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "challenge.webauthn.registration_started",
            "pending",
            challenge_id=challenge.id,
        )
        session.commit()
        return _api_success({
            "challenge_id": challenge.id,
            "options": json.loads(options_to_json(options)),
            "expires_in": policy["challenge_ttl_seconds"],
        }, 201)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/webauthn/enroll/verify", methods=["POST"])
@require_auth()
def verify_webauthn_enrollment_route():
    current_user = get_current_user()
    payload = request.get_json(silent=True) or {}
    challenge_id = str(payload.get("challenge_id") or "")
    credential = payload.get("credential")
    if not challenge_id or not isinstance(credential, dict):
        return _api_error("invalid_request", "challenge_id and credential are required.", 400)
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    session = SessionLocal()
    try:
        challenge = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            challenge_type="webauthn_registration",
        ).with_for_update().first()
        if challenge is None:
            return _api_error("resource_not_found", "WebAuthn registration challenge not found.", 404)
        if challenge.status != "pending" or _is_expired(challenge.expires_at) or challenge.attempts >= policy["attempt_limit"]:
            return _api_error("invalid_mfa_challenge", "The WebAuthn registration challenge is expired or exhausted.", 401)
        try:
            verification = _verify_webauthn_credential(
                credential,
                str((challenge.challenge_data or {}).get("challenge") or ""),
                registration=True,
            )
        except Exception as exc:
            logger.info("WebAuthn registration verification rejected (%s)", type(exc).__name__)
            _record_webauthn_failure(session, challenge, policy)
            session.commit()
            return _api_error("invalid_webauthn_credential", "The WebAuthn credential could not be verified.", 401)

        credential_id = _b64url_encode(verification.credential_id)
        if session.query(MFAFactor.id).filter_by(credential_id=credential_id).first():
            _record_webauthn_failure(
                session,
                challenge,
                policy,
                event_type="factor.webauthn.duplicate_registration",
            )
            session.commit()
            return _api_error("webauthn_credential_exists", "This security key is already registered.", 409)
        device_type = getattr(verification.credential_device_type, "value", str(verification.credential_device_type))
        factor_kind = "passkey" if device_type == "multi_device" else "security_key"
        existing_active = session.query(MFAFactor.id).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            status="active",
        ).first() is not None
        factor_id = f"mfa_factor_{uuid.uuid4().hex}"
        now = _now_utc()
        factor = MFAFactor(
            id=factor_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="webauthn",
            factor_kind=factor_kind,
            display_name=str(payload.get("display_name") or ("Passkey" if factor_kind == "passkey" else "Security key")).strip()[:128] or "WebAuthn authenticator",
            credential_id=credential_id,
            credential_public_key=_b64url_encode(verification.credential_public_key),
            sign_count=int(verification.sign_count or 0),
            status="active",
            failed_attempts=0,
            metadata_json={
                "backup_eligible": bool(getattr(verification, "credential_backed_up", False)),
                "aaguid": str(getattr(verification, "aaguid", "")),
                "transports": [
                    value for value in (credential.get("response", {}).get("transports") or [])
                    if value in {"usb", "nfc", "ble", "internal", "hybrid", "smart-card"}
                ],
            },
            created_at=now,
            confirmed_at=now,
            last_used_at=now,
        )
        session.add(factor)
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).with_for_update().first()
        if account is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        mfa_was_enabled = bool(account.mfa_enabled)
        account.mfa_enabled = True
        account.authorization_version += 1
        challenge.status = "verified"
        if not existing_active and session.query(MFARecovery.id).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            used_at=None,
        ).first() is None:
            recovery_codes, recovery_hashes = _new_recovery_codes(policy["recovery_code_count"])
            _store_mfa_recovery_codes(session, current_user.tenant_id, current_user.user_id, recovery_hashes)
        else:
            recovery_codes = []
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "factor.webauthn.enrolled",
            "success",
            factor_id=factor.id,
            challenge_id=challenge.id,
            details={"factor_kind": factor_kind},
        )
        if not mfa_was_enabled:
            _queue_mfa_security_email(
                session,
                account,
                key="mfa_enabled",
                event_id=factor.id,
                event_timestamp=now,
                details={
                    "confirmation_of_mfa_activation": "Multi-factor authentication is enabled.",
                    "activation_timestamp": now,
                    "authentication_method_category": (
                        "Passkey" if factor_kind == "passkey" else "Security key"
                    ),
                    "recovery_method_guidance": (
                        "Store your recovery codes securely. They are shown only once."
                    ),
                    "instructions_if_activation_was_unauthorized": (
                        "If you did not enable this, contact PesaGuard support immediately."
                    ),
                },
            )
        session.commit()
        return _api_success({
            "status": "enabled",
            "factor": _mfa_factor_view(factor),
            "recovery_codes": recovery_codes,
            "recovery_codes_shown_once": bool(recovery_codes),
        }, 201)
    finally:
        session.close()


def _webauthn_assertion_factor(
    session,
    *,
    tenant_id: str,
    user_id: str,
    credential: Dict[str, Any],
) -> Optional[MFAFactor]:
    credential_id = credential.get("id")
    raw_id = credential.get("rawId")
    if (
        credential.get("type") != "public-key"
        or not isinstance(credential_id, str)
        or not isinstance(raw_id, str)
        or not hmac.compare_digest(credential_id, raw_id)
    ):
        return None
    return session.query(MFAFactor).filter_by(
        tenant_id=tenant_id,
        user_id=user_id,
        factor_type="webauthn",
        credential_id=credential_id,
        status="active",
    ).with_for_update().first()


def _verify_webauthn_assertion(
    session,
    challenge: MFAChallenge,
    credential: Dict[str, Any],
    policy: Dict[str, Any],
) -> tuple[Optional[MFAFactor], Optional[str]]:
    factor = _webauthn_assertion_factor(
        session,
        tenant_id=challenge.tenant_id,
        user_id=challenge.user_id,
        credential=credential,
    )
    if factor is None:
        return None, "unknown_credential"
    now = _now_utc()
    if factor.locked_until is not None:
        locked_until = factor.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            return factor, "factor_locked"
        factor.status = "active"
        factor.locked_until = None
        factor.failed_attempts = 0
    try:
        verification = _verify_webauthn_credential(
            credential,
            str((challenge.challenge_data or {}).get("challenge") or ""),
            registration=False,
            factor=factor,
        )
    except Exception as exc:
        logger.info("WebAuthn assertion verification rejected (%s)", type(exc).__name__)
        return factor, "invalid_assertion"
    new_sign_count = int(verification.new_sign_count or 0)
    current_sign_count = int(factor.sign_count or 0)
    if current_sign_count > 0 and new_sign_count <= current_sign_count:
        return factor, "signature_counter_replay"
    factor.sign_count = max(current_sign_count, new_sign_count)
    factor.failed_attempts = 0
    factor.locked_until = None
    factor.last_used_at = now
    return factor, None


@_idempotent_route("/auth/mfa/webauthn/login/verify", methods=["POST"])
@rate_limit(max_requests_per_minute=10, endpoint_name="mfa_webauthn_login_verify", fail_closed=True)
def verify_webauthn_login_route():
    payload = request.get_json(silent=True) or {}
    challenge_id = str(payload.get("challenge_id") or "")
    credential = payload.get("credential")
    if not challenge_id or not isinstance(credential, dict):
        return _api_error("invalid_request", "challenge_id and credential are required.", 400)
    session = SessionLocal()
    user_record = None
    try:
        challenge = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            challenge_type="webauthn_login",
        ).with_for_update().first()
        if challenge is None:
            return _api_error("invalid_mfa_challenge", "The WebAuthn sign-in challenge is invalid.", 401)
        policy = _mfa_policy_for_tenant(challenge.tenant_id)
        if challenge.status != "pending" or _is_expired(challenge.expires_at) or challenge.attempts >= policy["attempt_limit"]:
            return _api_error("invalid_mfa_challenge", "The WebAuthn sign-in challenge is expired or exhausted.", 401)
        account = session.query(UserAccount).filter_by(
            id=challenge.user_id,
            tenant_id=challenge.tenant_id,
        ).with_for_update().first()
        challenge_data = dict(challenge.challenge_data or {})
        if (
            account is None
            or account.status != "active"
            or int(account.authorization_version or 0) != int(challenge_data.get("authorization_version", -1))
        ):
            challenge.status = "failed"
            _record_mfa_event(
                session,
                challenge.tenant_id,
                challenge.user_id,
                "challenge.webauthn.account_changed",
                "denied",
                challenge_id=challenge.id,
            )
            session.commit()
            return _api_error("invalid_mfa_challenge", "The account changed after this sign-in challenge was issued.", 401)
        factor, failure_reason = _verify_webauthn_assertion(session, challenge, credential, policy)
        if failure_reason:
            _record_webauthn_failure(session, challenge, policy, factor=factor)
            session.commit()
            return _api_error("invalid_webauthn_credential", "The WebAuthn assertion could not be verified.", 401)
        challenge.status = "verified"
        _record_mfa_event(
            session,
            challenge.tenant_id,
            challenge.user_id,
            "factor.webauthn.verified",
            "success",
            factor_id=factor.id if factor else None,
            challenge_id=challenge.id,
        )
        user_record = account
        device_id = str(challenge_data.get("device_id") or "")
        session.commit()
    finally:
        session.close()

    if user_record is None:
        return _api_error("invalid_mfa_challenge", "The WebAuthn sign-in challenge is invalid.", 401)
    location_info = _trusted_location_from_request()
    risk_result, revoked_device = _assess_login_risk(
        user_record,
        device_id,
        get_client_ip(request),
        request.headers.get("User-Agent"),
        location_info,
    )
    if revoked_device or risk_result.get("action") in {"block", "review"}:
        _authentication_audit(
            user_record.tenant_id,
            "login.risk_blocked",
            "denied",
            user_id=user_record.id,
            reason="revoked_device" if revoked_device else f"risk_{risk_result.get('risk_level')}",
        )
        return _api_error("login_blocked_for_review", "This sign-in cannot be completed under current risk policy.", 403)

    _clear_login_failures(user_record)
    user_record.status = "active"
    with SessionLocal() as account_session:
        db_user = account_session.query(UserAccount).filter_by(
            id=user_record.id,
            tenant_id=user_record.tenant_id,
        ).with_for_update().first()
        if db_user is None or db_user.status != "active":
            return _api_error("invalid_mfa_challenge", "The account is no longer active.", 401)
        db_user.attributes = user_record.attributes
        db_user.status = "active"
        identity = _upsert_user_identity(
            account_session,
            db_user,
            email_verified=bool(user_record.attributes.get("email_verified", False)),
        )
        identity.last_login_at = _now_utc()
        identity.last_activity_at = identity.last_login_at
        account_session.commit()

    access_token, refresh_token, session_id = _issue_refresh_and_access_tokens(
        user_record,
        device_id=device_id,
        user_agent=request.headers.get("User-Agent"),
        ip_address=get_client_ip(request),
    )
    _create_session_record(
        user_record,
        session_id,
        device_id,
        request.headers.get("User-Agent"),
        get_client_ip(request),
        authentication_method="password+webauthn",
        mfa_verified=True,
        location_info=location_info,
        risk_result=risk_result,
    )
    _send_login_detected_alert(user_record, session_id)
    _authentication_audit(
        user_record.tenant_id,
        "login.succeeded",
        "success",
        user_id=user_record.id,
        reason="password+webauthn_verified",
    )
    principal = _build_local_jwt_user(user_record)
    return jsonify({
        "token": access_token,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "session_id": session_id,
        "user": {
            "id": principal.user_id,
            "username": principal.username,
            "tenant_id": principal.tenant_id,
            "email_verified": bool((user_record.attributes or {}).get("email_verified", False)),
            "onboarding_completed": bool((user_record.attributes or {}).get("onboarding_completed", False)),
            "roles": principal.roles,
            "permissions": principal.permissions,
        },
        "user_id": principal.user_id,
        "username": principal.username,
        "tenant_id": principal.tenant_id,
        "email_verified": bool((user_record.attributes or {}).get("email_verified", False)),
        "onboarding_completed": bool((user_record.attributes or {}).get("onboarding_completed", False)),
        "roles": principal.roles,
        "permissions": principal.permissions,
        "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
        "device_id": device_id,
        "risk": {
            "score": risk_result["risk_score"],
            "level": risk_result["risk_level"],
            "signals": risk_result["signals"],
        },
    }), 200


@_idempotent_route("/auth/mfa/webauthn/step-up/options", methods=["POST"])
@require_auth()
def begin_webauthn_step_up_route():
    current_user = get_current_user()
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    if "webauthn" not in policy["allowed_factors"]:
        return _api_error("mfa_factor_not_allowed", "WebAuthn step-up is disabled by tenant policy.", 403)
    session_id = getattr(current_user, "session_id", None)
    with SessionLocal() as session:
        auth_session = session.query(UserSession).filter_by(
            id=session_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            active=True,
            state="ACTIVE",
        ).first() if session_id else None
        if auth_session is None:
            return _api_error("step_up_required", "A valid authenticated session is required.", 401)
        factors = session.query(MFAFactor).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="webauthn",
            status="active",
        ).all()
        if not factors:
            return _api_error("mfa_factor_unavailable", "No active WebAuthn factor is enrolled.", 400)
        try:
            challenge, options = _start_webauthn_assertion(
                session,
                tenant_id=current_user.tenant_id,
                user_id=current_user.user_id,
                factors=factors,
                challenge_type="webauthn_step_up",
                challenge_data={"session_id": session_id},
                policy=policy,
            )
        except (ValueError, RuntimeError) as exc:
            logger.warning("WebAuthn step-up configuration rejected: %s", exc)
            return _api_error("webauthn_unavailable", "WebAuthn is not configured for this origin.", 503)
        session.commit()
        return _api_success({
            "challenge_id": challenge.id,
            "options": options,
            "expires_in": policy["challenge_ttl_seconds"],
        }, 201)


@_idempotent_route("/auth/mfa/webauthn/step-up/verify", methods=["POST"])
@require_auth()
def verify_webauthn_step_up_route():
    current_user = get_current_user()
    session_id = getattr(current_user, "session_id", None)
    payload = request.get_json(silent=True) or {}
    challenge_id = str(payload.get("challenge_id") or "")
    credential = payload.get("credential")
    if not challenge_id or not isinstance(credential, dict):
        return _api_error("invalid_request", "challenge_id and credential are required.", 400)
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    session = SessionLocal()
    try:
        challenge = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            challenge_type="webauthn_step_up",
        ).with_for_update().first()
        if (
            challenge is None
            or challenge.status != "pending"
            or _is_expired(challenge.expires_at)
            or challenge.attempts >= policy["attempt_limit"]
            or (challenge.challenge_data or {}).get("session_id") != session_id
        ):
            return _api_error("invalid_mfa_challenge", "The WebAuthn step-up challenge is invalid or expired.", 401)
        factor, failure_reason = _verify_webauthn_assertion(session, challenge, credential, policy)
        if failure_reason:
            _record_webauthn_failure(session, challenge, policy, factor=factor)
            session.commit()
            return _api_error("invalid_webauthn_credential", "The WebAuthn assertion could not be verified.", 401)
        challenge.status = "verified"
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "step_up.webauthn.verified",
            "success",
            factor_id=factor.id if factor else None,
            challenge_id=challenge.id,
        )
        session.commit()
        return _api_success({
            "verified": True,
            "mfa_challenge_id": challenge.id,
            "expires_at": challenge.expires_at.isoformat(),
            "single_use": True,
        }, 200)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/factors", methods=["GET"])
@require_auth()
def list_mfa_factors_route():
    current_user = get_current_user()
    with SessionLocal() as session:
        factors = session.query(MFAFactor).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
        ).order_by(MFAFactor.created_at.desc()).all()
        recovery_count = session.query(MFARecovery).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            used_at=None,
        ).count()
        policy = _mfa_policy_for_tenant(current_user.tenant_id)
        return _api_success({
            "mfa_enabled": bool(current_user.mfa_enabled),
            "factors": [_mfa_factor_view(factor) for factor in factors],
            "unused_recovery_codes": recovery_count,
            "policy": policy,
        }, 200)


@_idempotent_route("/auth/mfa/policy", methods=["GET"])
@require_auth()
def get_mfa_policy_route():
    current_user = get_current_user()
    return _api_success({"policy": _mfa_policy_for_tenant(current_user.tenant_id)}, 200)


@_idempotent_route("/auth/mfa/policy", methods=["PUT"])
@require_auth("manage:mfa")
@require_privileged_operation_mfa
def update_mfa_policy_route():
    current_user = get_current_user()
    payload = request.get_json(silent=True) or {}
    allowed_fields = set(_DEFAULT_MFA_POLICY)
    if not isinstance(payload, dict) or set(payload) - allowed_fields:
        return _api_error("invalid_mfa_policy", "The MFA policy contains unsupported fields.", 400)
    previous = _mfa_policy_for_tenant(current_user.tenant_id)
    candidate = {**previous, **payload}
    policy = _normalize_mfa_policy(candidate, current_user.tenant_id, strict=True)
    if policy is None:
        return _api_error("invalid_mfa_policy", "The MFA policy values are invalid or unsafe.", 400)
    session = SessionLocal()
    try:
        record = session.query(MFAPolicy).filter_by(tenant_id=current_user.tenant_id).with_for_update().first()
        if record is None:
            record = MFAPolicy(
                id=f"mfa_policy_{uuid.uuid4().hex}",
                tenant_id=current_user.tenant_id,
                policy=policy,
                version=1,
                updated_by=current_user.user_id,
                created_at=_now_utc(),
                updated_at=_now_utc(),
            )
            session.add(record)
        else:
            record.policy = policy
            record.version += 1
            record.updated_by = current_user.user_id
            record.updated_at = _now_utc()
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "policy.updated",
            "success",
            details={"version": record.version},
        )
        session.commit()
        return _api_success({"policy": policy, "version": record.version}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/enroll", methods=["POST"])
@require_auth()
def enroll_mfa_route():
    """Create an encrypted pending TOTP factor and reveal setup material once."""
    current_user = get_current_user()
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    if "totp" not in policy["allowed_factors"]:
        return _api_error("mfa_factor_not_allowed", "TOTP enrollment is disabled by tenant policy.", 403)
    payload = request.get_json(silent=True) or {}
    replace_factor_id = str(payload.get("replace_factor_id") or "").strip() or None
    if replace_factor_id:
        with SessionLocal() as check_session:
            old_factor = check_session.query(MFAFactor).filter_by(
                id=replace_factor_id,
                tenant_id=current_user.tenant_id,
                user_id=current_user.user_id,
                status="active",
            ).first()
            account = check_session.query(UserAccount).filter_by(
                id=current_user.user_id,
                tenant_id=current_user.tenant_id,
            ).first()
            if old_factor is None or account is None:
                return _api_error("resource_not_found", "Active MFA factor not found.", 404)
        if not _verify_mfa_code(account, str(payload.get("current_code") or "")):
            return _api_error("invalid_mfa", "A valid current MFA code is required to replace this factor.", 401)

    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    recovery_codes, recovery_hashes = _new_recovery_codes(policy["recovery_code_count"])
    now = _now_utc()
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if account is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        session.query(MFAFactor).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="totp",
            status="pending",
        ).update({MFAFactor.status: "revoked", MFAFactor.revoked_at: now}, synchronize_session=False)
        factor_id = f"mfa_factor_{uuid.uuid4().hex}"
        session.add(MFAFactor(
            id=factor_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="totp",
            factor_kind="totp",
            display_name="Authenticator",
            secret_encrypted=encrypt_value(secret),
            status="pending",
            failed_attempts=0,
            metadata_json={
                "pending_recovery_code_hashes": recovery_hashes,
                "replacement_factor_id": replace_factor_id,
            },
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        ))
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "factor.totp.enrollment_started",
            "pending",
            factor_id=factor_id,
            details={"replacement": bool(replace_factor_id)},
        )
        session.commit()
        issuer = os.getenv("PESAGUARD_MFA_ISSUER", "PesaGuard").strip()[:64] or "PesaGuard"
        label = f"{issuer}:{account.email or account.username}"
        uri = f"otpauth://totp/{quote(label, safe='')}?{urlencode({'secret': secret, 'issuer': issuer, 'algorithm': 'SHA1', 'digits': 6, 'period': 30})}"
        qr_buffer = BytesIO()
        qrcode.make(uri).save(qr_buffer, format="PNG")
        return _api_success({
            "status": "pending",
            "factor_id": factor_id,
            "secret": secret,
            "otpauth_uri": uri,
            "qr_code": "data:image/png;base64," + base64.b64encode(qr_buffer.getvalue()).decode("ascii"),
            "recovery_codes": recovery_codes,
            "expires_in": 900,
            "secret_exposed_once": True,
        }, 201)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/enroll/verify", methods=["POST"])
@require_auth()
def verify_mfa_enrollment_route():
    """Activate a pending TOTP factor after bounded, replay-safe verification."""
    code = str((request.get_json(silent=True) or {}).get("code") or "").strip()
    current_user = get_current_user()
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    session = SessionLocal()
    try:
        factor = session.query(MFAFactor).filter_by(
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            factor_type="totp",
            status="pending",
        ).order_by(MFAFactor.created_at.desc()).with_for_update().first()
        if factor is None:
            return _api_error("mfa_enrollment_not_started", "Start MFA enrollment before verification.", 400)
        if factor.expires_at is None or _is_expired(factor.expires_at):
            factor.status = "revoked"
            factor.revoked_at = _now_utc()
            _record_mfa_event(
                session,
                current_user.tenant_id,
                current_user.user_id,
                "factor.totp.enrollment_expired",
                "denied",
                factor_id=factor.id,
            )
            session.commit()
            return _api_error("mfa_enrollment_expired", "The pending MFA enrollment has expired.", 401)
        if factor.failed_attempts >= policy["attempt_limit"]:
            return _api_error("mfa_factor_locked", "Too many invalid enrollment codes; start enrollment again.", 423)
        try:
            secret = str(decrypt_value(factor.secret_encrypted))
        except (TypeError, ValueError, RuntimeError):
            logger.error("Unable to decrypt pending TOTP factor %s", factor.id, exc_info=True)
            return _api_error("mfa_configuration_error", "MFA enrollment state is invalid.", 500)
        counter = _matching_totp_counter(
            secret,
            code,
            clock_skew_steps=policy["totp_clock_skew_steps"],
        )
        if counter is None:
            factor.failed_attempts = int(factor.failed_attempts or 0) + 1
            locked = factor.failed_attempts >= policy["attempt_limit"]
            if locked:
                factor.status = "locked"
                factor.locked_until = _now_utc() + timedelta(seconds=policy["lockout_seconds"])
            _record_mfa_event(
                session,
                current_user.tenant_id,
                current_user.user_id,
                "factor.totp.enrollment_failed",
                "denied",
                factor_id=factor.id,
                details={"attempts": factor.failed_attempts},
            )
            session.commit()
            return _api_error(
                "invalid_mfa",
                "The TOTP code is invalid." if not locked else "Enrollment locked after too many invalid codes.",
                401 if not locked else 423,
            )
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if account is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        mfa_was_enabled = bool(account.mfa_enabled)
        now = _now_utc()
        factor.status = "active"
        factor.last_used_counter = counter
        factor.confirmed_at = now
        factor.last_used_at = now
        factor.failed_attempts = 0
        factor.locked_until = None
        metadata = dict(factor.metadata_json or {})
        pending_hashes = metadata.pop("pending_recovery_code_hashes", [])
        replacement_factor_id = metadata.pop("replacement_factor_id", None)
        factor.metadata_json = metadata
        _store_mfa_recovery_codes(
            session,
            current_user.tenant_id,
            current_user.user_id,
            pending_hashes if isinstance(pending_hashes, list) else [],
        )
        if replacement_factor_id:
            old_factor = session.query(MFAFactor).filter_by(
                id=replacement_factor_id,
                tenant_id=current_user.tenant_id,
                user_id=current_user.user_id,
                status="active",
            ).with_for_update().first()
            if old_factor is None:
                session.rollback()
                return _api_error("replacement_factor_changed", "The factor selected for replacement is no longer active.", 409)
            old_factor.status = "revoked"
            old_factor.revoked_at = now
            _record_mfa_event(
                session,
                current_user.tenant_id,
                current_user.user_id,
                "factor.replaced",
                "success",
                factor_id=old_factor.id,
                details={"replacement_factor_id": factor.id},
            )
        account.mfa_enabled = True
        account.authorization_version += 1
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "factor.totp.enrolled",
            "success",
            factor_id=factor.id,
            details={"replacement": bool(replacement_factor_id)},
        )
        if not mfa_was_enabled:
            _queue_mfa_security_email(
                session,
                account,
                key="mfa_enabled",
                event_id=factor.id,
                event_timestamp=now,
                details={
                    "confirmation_of_mfa_activation": "Multi-factor authentication is enabled.",
                    "activation_timestamp": now,
                    "authentication_method_category": "Authenticator app",
                    "recovery_method_guidance": (
                        "Store your recovery codes securely. They are shown only once."
                    ),
                    "instructions_if_activation_was_unauthorized": (
                        "If you did not enable this, contact PesaGuard support immediately."
                    ),
                },
            )
        session.commit()
        return _api_success({
            "status": "enabled",
            "factor_id": factor.id,
            "mfa_enabled": True,
            "recovery_codes_saved": len(pending_hashes) if isinstance(pending_hashes, list) else 0,
        }, 200)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/factors/<factor_id>/revoke", methods=["POST"])
@require_auth()
def revoke_mfa_factor_route(factor_id: str):
    current_user = get_current_user()
    code = str((request.get_json(silent=True) or {}).get("code") or "").strip()
    with SessionLocal() as lookup:
        account = lookup.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        factor = lookup.query(MFAFactor).filter_by(
            id=factor_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            status="active",
        ).first()
    if account is None or factor is None:
        return _api_error("resource_not_found", "Active MFA factor not found.", 404)
    if not _verify_mfa_code(account, code):
        return _api_error("invalid_mfa", "A valid MFA code is required to revoke a factor.", 401)
    session = SessionLocal()
    try:
        factor = session.query(MFAFactor).filter_by(
            id=factor_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
            status="active",
        ).with_for_update().first()
        if factor is None:
            return _api_error("resource_not_found", "Active MFA factor not found.", 404)
        remaining = session.query(MFAFactor).filter(
            MFAFactor.tenant_id == current_user.tenant_id,
            MFAFactor.user_id == current_user.user_id,
            MFAFactor.status == "active",
            MFAFactor.id != factor.id,
        ).count()
        if remaining == 0 and _mfa_is_required(account):
            return _api_error("required_factor", "Privileged account policy requires at least one active factor.", 409)
        factor.status = "revoked"
        factor.revoked_at = _now_utc()
        now = factor.revoked_at
        factor.secret_encrypted = None
        factor.credential_public_key = None
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).with_for_update().first()
        mfa_was_enabled = bool(account and account.mfa_enabled)
        if account is not None:
            account.mfa_enabled = remaining > 0
            account.authorization_version += 1
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "factor.revoked",
            "success",
            factor_id=factor.id,
        )
        if account is not None and mfa_was_enabled and remaining == 0:
            _queue_mfa_security_email(
                session,
                account,
                key="mfa_disabled",
                event_id=factor.id,
                event_timestamp=now,
                details={
                    "confirmation_of_mfa_deactivation": (
                        "Multi-factor authentication was disabled for your account."
                    ),
                    "timestamp": now,
                    "security_implications": (
                        "Your account has fewer sign-in protections. Enable MFA again if this was intentional."
                    ),
                    "instructions_for_re_enabling_mfa": (
                        "Sign in and enable MFA from your account security settings."
                    ),
                    "unauthorized_activity_reporting_link": (
                        public_url("/support")
                    ),
                    "change_source_where_appropriate": "User-initiated factor revocation.",
                },
            )
        session.commit()
    finally:
        session.close()
    _revoke_user_sessions(current_user.user_id, current_user.tenant_id, "MFA factor revoked")
    return _api_success({"status": "factor_revoked", "factor_id": factor_id}, 200)


@_idempotent_route("/auth/mfa/recovery-codes/regenerate", methods=["POST"])
@require_auth()
def regenerate_mfa_recovery_codes_route():
    """Replace all outstanding recovery codes after current-factor verification."""
    current_user = get_current_user()
    code = str((request.get_json(silent=True) or {}).get("code") or "").strip()
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
    if account is None or not account.mfa_enabled:
        return _api_error("mfa_not_enabled", "MFA is not enabled for this account.", 400)
    if not _verify_mfa_code(account, code):
        return _api_error("invalid_mfa", "The current MFA code is invalid.", 401)
    policy = _mfa_policy_for_tenant(current_user.tenant_id)
    recovery_codes, recovery_hashes = _new_recovery_codes(policy["recovery_code_count"])
    with SessionLocal() as session:
        _store_mfa_recovery_codes(session, current_user.tenant_id, current_user.user_id, recovery_hashes)
        _record_mfa_event(
            session,
            current_user.tenant_id,
            current_user.user_id,
            "recovery_codes.regenerated",
            "success",
            details={"count": len(recovery_codes)},
        )
        session.commit()
    return _api_success({"status": "rotated", "recovery_codes": recovery_codes}, 200)


@_idempotent_route("/auth/mfa/email/request", methods=["POST"])
@require_auth()
def request_mfa_email_verification_route():
    """Create a short-lived email MFA challenge for the authenticated account."""
    current_user = get_current_user()
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(id=current_user.user_id, tenant_id=current_user.tenant_id).first()
        if account is None or not account.email:
            return _api_error("email_unavailable", "No verified email is available for this account.", 400)
        code = f"{secrets.randbelow(1_000_000):06d}"
        challenge_id = f"mfa_email_{uuid.uuid4().hex[:12]}"
        session.add(MFAChallenge(
            id=challenge_id,
            user_id=account.id,
            tenant_id=account.tenant_id,
            code_hash=hashlib.sha256(code.encode("utf-8")).hexdigest(),
            status="pending",
            expires_at=_now_utc() + timedelta(minutes=10),
            attempts=0,
        ))
        session.commit()
        if _is_production_environment():
            mail_result = send_login_security_otp_email(
                to=account.email,
                code=code,
                ip_address=get_client_ip(request) or "unknown",
                device=request.headers.get("User-Agent", "Unknown device")[:160],
                user_id=account.id,
                otp_window_id=challenge_id,
                expires_in_minutes=10,
            )
            delivered, delivery_error = mail_result.ok, mail_result.error_code
            if not delivered:
                session.query(MFAChallenge).filter_by(id=challenge_id).update({MFAChallenge.status: "delivery_failed"})
                session.commit()
                logger.error("MFA email delivery failed for challenge %s: %s", challenge_id, delivery_error)
                return _api_error("email_delivery_failed", "Unable to deliver the MFA verification email.", 503)
            return _api_success({"challenge_id": challenge_id, "status": "sent", "expires_in": 600}, 201)
        return _api_success({"challenge_id": challenge_id, "status": "sent", "verification_code": code, "expires_in": 600}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/email/verify", methods=["POST"])
@require_auth()
def verify_mfa_email_route():
    """Consume an email MFA challenge with bounded attempts and expiry."""
    data = request.json or {}
    current_user = get_current_user()
    challenge_id = str(data.get("challenge_id") or "")
    code = str(data.get("code") or "")
    session = SessionLocal()
    try:
        record = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            user_id=current_user.user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if record is None:
            return _api_error("resource_not_found", "Email MFA challenge not found.", 404)
        if record.status != "pending" or _is_expired(record.expires_at) or record.attempts >= 5:
            return _api_error("invalid_mfa", "The email MFA challenge is expired or exhausted.", 401)
        record.attempts += 1
        verified = hmac.compare_digest(record.code_hash, hashlib.sha256(code.encode("utf-8")).hexdigest())
        record.status = "verified" if verified else ("failed" if record.attempts >= 5 else "pending")
        session.commit()
        return _api_success({"verified": verified, "challenge_id": challenge_id, "status": record.status}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/reset/request", methods=["POST"])
@require_auth()
def request_mfa_reset_route():
    """Start a reset workflow for the caller or a tenant-scoped user."""
    current_user = get_current_user()
    data = request.json or {}
    target_user_id = data.get("user_id") or current_user.user_id
    if target_user_id != current_user.user_id and "manage:mfa" not in current_user.permissions:
        return _api_error("permission_denied", "MFA reset for another user requires manage:mfa.", 403)
    session = SessionLocal()
    try:
        account = session.query(UserAccount).filter_by(id=target_user_id, tenant_id=current_user.tenant_id).first()
        if account is None or not account.email:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        code = f"{secrets.randbelow(1_000_000):06d}"
        challenge_id = f"mfa_reset_{uuid.uuid4().hex[:12]}"
        session.add(MFAChallenge(
            id=challenge_id,
            user_id=account.id,
            tenant_id=account.tenant_id,
            code_hash=hashlib.sha256(code.encode("utf-8")).hexdigest(),
            status="pending",
            expires_at=_now_utc() + timedelta(minutes=15),
            attempts=0,
        ))
        session.commit()
        if _is_production_environment():
            mail_result = send_login_security_otp_email(
                to=account.email,
                code=code,
                ip_address=get_client_ip(request) or "unknown",
                device="MFA reset",
                user_id=account.id,
                otp_window_id=challenge_id,
                expires_in_minutes=15,
            )
            delivered, delivery_error = mail_result.ok, mail_result.error_code
            if not delivered:
                session.query(MFAChallenge).filter_by(id=challenge_id).update({MFAChallenge.status: "delivery_failed"})
                session.commit()
                logger.error("MFA reset email delivery failed for challenge %s: %s", challenge_id, delivery_error)
                return _api_error("email_delivery_failed", "Unable to deliver the MFA reset email.", 503)
            return _api_success({"challenge_id": challenge_id, "status": "sent", "expires_in": 900}, 201)
        return _api_success({"challenge_id": challenge_id, "status": "sent", "verification_code": code, "expires_in": 900}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/reset/confirm", methods=["POST"])
@require_auth()
def confirm_mfa_reset_route():
    """Complete a verified MFA reset and invalidate all existing sessions."""
    data = request.json or {}
    current_user = get_current_user()
    target_user_id = data.get("user_id") or current_user.user_id
    if target_user_id != current_user.user_id and "manage:mfa" not in current_user.permissions:
        return _api_error("permission_denied", "MFA reset for another user requires manage:mfa.", 403)
    session = SessionLocal()
    try:
        record = session.query(MFAChallenge).filter_by(
            id=data.get("challenge_id"),
            user_id=target_user_id,
            tenant_id=current_user.tenant_id,
            status="pending",
        ).first()
        if record is None or _is_expired(record.expires_at) or record.attempts >= 5:
            return _api_error("invalid_mfa_reset", "The MFA reset challenge is invalid or expired.", 401)
        record.attempts += 1
        if not hmac.compare_digest(record.code_hash, hashlib.sha256(str(data.get("code") or "").encode("utf-8")).hexdigest()):
            if record.attempts >= 5:
                record.status = "failed"
            session.commit()
            return _api_error("invalid_mfa_reset", "The MFA reset code is invalid.", 401)
        account = session.query(UserAccount).filter_by(id=target_user_id, tenant_id=current_user.tenant_id).first()
        if account is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
        mfa_was_enabled = bool(account.mfa_enabled)
        now = _now_utc()
        attrs = dict(account.attributes or {})
        for key in ("mfa_totp_secret", "mfa_pending_secret", "mfa_recovery_code_hashes", "mfa_pending_recovery_code_hashes"):
            attrs.pop(key, None)
        account.attributes = attrs
        account.mfa_enabled = False
        account.authorization_version += 1
        record.status = "verified"
        if mfa_was_enabled:
            _queue_mfa_security_email(
                session,
                account,
                key="mfa_disabled",
                event_id=record.id,
                event_timestamp=now,
                details={
                    "confirmation_of_mfa_deactivation": (
                        "Multi-factor authentication was disabled for your account."
                    ),
                    "timestamp": now,
                    "security_implications": (
                        "Your account has fewer sign-in protections. Enable MFA again if this was intentional."
                    ),
                    "instructions_for_re_enabling_mfa": (
                        "Sign in and enable MFA from your account security settings."
                    ),
                    "unauthorized_activity_reporting_link": (
                        public_url("/support")
                    ),
                    "change_source_where_appropriate": "Verified MFA reset.",
                },
            )
        session.commit()
    finally:
        session.close()
    _revoke_user_sessions(target_user_id, current_user.tenant_id, "mfa reset")
    return _api_success({"status": "reset", "mfa_enabled": False}, 200)


@_idempotent_route("/auth/mfa/challenge", methods=["POST"])
@require_auth("manage:mfa")
def create_mfa_challenge_route():
    """Create an MFA challenge for a user."""
    data = request.json or {}
    current_user = get_current_user()
    user_id = data.get("user_id") or current_user.user_id
    if user_id != current_user.user_id:
        target_session = SessionLocal()
        try:
            target = target_session.query(UserAccount).filter_by(id=user_id, tenant_id=current_user.tenant_id).first()
        finally:
            target_session.close()
        if target is None:
            return _api_error("resource_not_found", "MFA user not found.", 404)
    challenge_id = f"mfa_{uuid.uuid4().hex[:12]}"
    code = f"{secrets.randbelow(1_000_000):06d}"
    session = SessionLocal()
    try:
        record = MFAChallenge(
            id=challenge_id,
            user_id=user_id,
            tenant_id=current_user.tenant_id,
            code_hash=hashlib.sha256(code.encode("utf-8")).hexdigest(),
            status="pending",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            attempts=0,
        )
        session.add(record)
        session.commit()
        return _api_success({"challenge_id": challenge_id, "status": "pending", "user_id": user_id}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/mfa/verify", methods=["POST"])
@require_auth("manage:mfa")
def verify_mfa_route():
    """Verify an MFA challenge code."""
    data = request.json or {}
    user_id = data.get("user_id")
    challenge_id = data.get("challenge_id")
    code = data.get("code")
    if not user_id or not challenge_id or not code:
        return _api_error("invalid_request", "user_id, challenge_id, and code are required.", 400)

    session = SessionLocal()
    try:
        current_user = get_current_user()
        record = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            user_id=user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if not record:
            return _api_error("resource_not_found", "MFA challenge not found.", 404)
        now = datetime.now(timezone.utc)
        if record.status != "pending" or record.expires_at <= now or record.attempts >= 5:
            return _api_success({"verified": False, "status": record.status}, 200)
        record.attempts += 1
        verified = hmac.compare_digest(record.code_hash, hashlib.sha256(str(code).encode("utf-8")).hexdigest())
        if not verified:
            from metrics import record_security_event
            record_security_event()
        record.status = "verified" if verified else ("failed" if record.attempts >= 5 else "pending")
        session.commit()
        return _api_success({"verified": verified, "status": record.status, "challenge_id": challenge_id}, 200)
    finally:
        session.close()


@_idempotent_route("/auth/passwordless/challenge", methods=["POST"])
@require_auth("manage:users")
def create_passwordless_challenge_route():
    """Create a passwordless challenge for a user."""
    data = request.json or {}
    current_user = get_current_user()
    user_id = data.get("user_id") or current_user.user_id
    if user_id != current_user.user_id:
        target_session = SessionLocal()
        try:
            target = target_session.query(UserAccount).filter_by(id=user_id, tenant_id=current_user.tenant_id).first()
        finally:
            target_session.close()
        if target is None:
            return _api_error("resource_not_found", "Passwordless user not found.", 404)
    challenge_id = f"pw_{uuid.uuid4().hex[:12]}"
    token = secrets.token_urlsafe(32)
    session = SessionLocal()
    try:
        record = PasswordlessChallenge(
            id=challenge_id,
            user_id=user_id,
            tenant_id=current_user.tenant_id,
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            status="pending",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            attempts=0,
        )
        session.add(record)
        session.commit()
        return _api_success({"challenge_id": challenge_id, "status": "pending", "user_id": user_id}, 201)
    finally:
        session.close()


@_idempotent_route("/auth/passwordless/verify", methods=["POST"])
@require_auth("manage:users")
def verify_passwordless_route():
    """Verify a passwordless challenge token."""
    data = request.json or {}
    user_id = data.get("user_id")
    challenge_id = data.get("challenge_id")
    token = data.get("token")
    if not user_id or not challenge_id or not token:
        return _api_error("invalid_request", "user_id, challenge_id, and token are required.", 400)

    session = SessionLocal()
    try:
        current_user = get_current_user()
        record = session.query(PasswordlessChallenge).filter_by(
            id=challenge_id,
            user_id=user_id,
            tenant_id=current_user.tenant_id,
        ).first()
        if not record:
            return _api_error("resource_not_found", "Passwordless challenge not found.", 404)
        now = datetime.now(timezone.utc)
        if record.status != "pending" or record.expires_at <= now or record.attempts >= 5:
            return _api_success({"verified": False, "status": record.status}, 200)
        record.attempts += 1
        verified = hmac.compare_digest(record.token_hash, hashlib.sha256(str(token).encode("utf-8")).hexdigest())
        if not verified:
            from metrics import record_security_event
            record_security_event()
        record.status = "verified" if verified else ("failed" if record.attempts >= 5 else "pending")
        session.commit()
        return _api_success({"verified": verified, "status": record.status, "challenge_id": challenge_id}, 200)
    finally:
        session.close()


# ============================================================================
# WEBHOOK MANAGEMENT
# ============================================================================

@_idempotent_route("/webhooks", methods=["POST"])
@require_auth("manage:webhooks")
@require_tenant_access()
def create_webhook():
    """Register a new outbound webhook configuration for a tenant."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    session = SessionLocal()

    try:
        webhook_mgr = WebhookManager(session)
        result = webhook_mgr.register_webhook(
            tenant_id=tenant_id,
            url=data.get("url"),
            event_types=data.get("event_types", ["escalation"]),
            retry_attempts=data.get("retry_attempts", 3),
            timeout_seconds=data.get("timeout_seconds", 10),
            commit=False,
        )
        if "error" in result:
            return jsonify(result), 400

        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="create_webhook",
            details={
                "webhook_id": result.get("id"),
                "endpoint_configured": bool(data.get("url")),
                "event_types": result.get("event_types"),
            },
        )
        _send_credentials_changed_alert(
            current_user.user_id,
            tenant_id,
            str(result["id"]),
            "Webhook signing secret",
        )
        return jsonify(result), 201
    finally:
        session.close()


@_idempotent_route("/webhooks", methods=["GET"])
@require_auth("manage:webhooks")
@require_tenant_access()
def list_webhooks():
    """List all registered webhooks for a tenant."""
    tenant_id = request.args.get("tenant_id")
    session = SessionLocal()

    try:
        webhook_mgr = WebhookManager(session)
        webhooks = webhook_mgr.get_webhooks(tenant_id)
        return jsonify({
            "tenant_id": tenant_id,
            "webhooks": [
                {
                    "id": w.id,
                    "url": w.url,
                    "event_types": w.event_types,
                    "active": w.active,
                    "created_at": w.created_at.isoformat() if w.created_at else None,
                }
                for w in webhooks
            ],
        }), 200
    finally:
        session.close()


@_idempotent_route("/webhooks/<webhook_id>", methods=["PUT"])
@require_auth()
@require_resource_access("manage:webhooks", "webhook_id")
def update_webhook(webhook_id: str):
    """Update webhook configuration details strictly scoped to caller tenant."""
    data = request.json or {}
    data.pop("tenant_id", None)
    current_user = get_current_user()
    tenant_id = getattr(current_user, "tenant_id", None)
    session = SessionLocal()

    try:
        webhook_mgr = WebhookManager(session)
        result = webhook_mgr.update_webhook(
            webhook_id,
            tenant_id=tenant_id,
            commit=False,
            **data,
        )
        if result.get("error") == "webhook_not_found":
            return jsonify(result), 404

        _record_action_audit(
            session,
            tenant_id=tenant_id or "default",
            actor=getattr(current_user, "user_id", "system"),
            action="update_webhook",
            details={"webhook_id": webhook_id, "changed_fields": sorted(data)},
        )
        return jsonify(result), 200
    finally:
        session.close()


@_idempotent_route("/webhooks/<webhook_id>/deliveries", methods=["GET"])
@require_auth()
@require_resource_access("manage:webhooks", "webhook_id")
def get_webhook_deliveries(webhook_id: str):
    """Retrieve delivery history logs for a specific webhook."""
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    current_user = get_current_user()
    tenant_id = getattr(current_user, "tenant_id", None)
    session = SessionLocal()

    try:
        webhook_mgr = WebhookManager(session)
        deliveries = webhook_mgr.get_delivery_history(webhook_id, tenant_id=tenant_id, limit=limit)
        return jsonify({
            "webhook_id": webhook_id,
            "deliveries": deliveries,
        }), 200
    finally:
        session.close()


# ============================================================================
# ESCALATION RULES
# ============================================================================

@_idempotent_route("/escalation-rules", methods=["POST"])
@require_auth("write:escalation_rules")
@require_tenant_access()
def create_escalation_rule():
    """Create a custom automated escalation rule for a tenant."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    session = SessionLocal()

    try:
        engine_instance = EscalationEngine(session)
        result = engine_instance.create_rule(
            tenant_id=tenant_id,
            name=data.get("name"),
            description=data.get("description"),
            condition_field=data.get("condition_field"),
            condition_operator=data.get("condition_operator"),
            condition_value=data.get("condition_value"),
            action=data.get("action"),
            target=data.get("target"),
            webhook_url=data.get("webhook_url"),
            priority=data.get("priority", 0),
        )
        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="create_escalation_rule",
            details={"rule_id": result.get("id"), "name": data.get("name")},
        )
        return jsonify(result), 201
    finally:
        session.close()


@_idempotent_route("/escalation-rules", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def list_escalation_rules():
    """List active escalation rules for a tenant."""
    tenant_id = request.args.get("tenant_id")
    session = SessionLocal()

    try:
        engine_instance = EscalationEngine(session)
        rules = engine_instance.get_rules(tenant_id)
        return jsonify({
            "tenant_id": tenant_id,
            "rules": rules,
        }), 200
    finally:
        session.close()


@_idempotent_route("/escalation-rules/<rule_id>", methods=["PUT"])
@require_auth()
@require_tenant_access()
@require_resource_access("write:escalation_rules", "rule_id")
def update_escalation_rule(rule_id: str):
    """Update an existing escalation rule configuration."""
    data = request.json or {}
    session = SessionLocal()

    try:
        engine_instance = EscalationEngine(session)
        tenant_id = data.get("tenant_id") or get_current_user().tenant_id
        rule_data = dict(data)
        rule_data.pop("tenant_id", None)
        result = engine_instance.update_rule(rule_id, tenant_id=tenant_id, **rule_data)
        return jsonify(result), 200
    finally:
        session.close()


# ============================================================================
# ON-CALL ROTATIONS
# ============================================================================

@_idempotent_route("/on-call/rotations", methods=["POST"])
@require_auth("manage:on_call")
@require_tenant_access()
def create_on_call_rotation():
    """Create an on-call schedule rotation entry."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    session = SessionLocal()

    try:
        service = OnCallService(session)
        shift_start = datetime.fromisoformat(data.get("shift_start"))
        shift_end = datetime.fromisoformat(data.get("shift_end"))

        result = service.create_rotation(
            tenant_id=tenant_id,
            operator_id=data.get("operator_id"),
            operator_name=data.get("operator_name"),
            operator_email=data.get("operator_email"),
            operator_phone=data.get("operator_phone"),
            shift_start=shift_start,
            shift_end=shift_end,
            escalation_level=data.get("escalation_level", 1),
        )
        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="create_on_call_rotation",
            details={"operator_id": data.get("operator_id"), "shift_start": shift_start.isoformat(), "shift_end": shift_end.isoformat()},
        )
        return jsonify(result), 201
    finally:
        session.close()


@_idempotent_route("/on-call/rotations/active", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def get_active_on_call():
    """Retrieve active on-call coverage status for a tenant."""
    tenant_id = request.args.get("tenant_id")
    session = SessionLocal()

    try:
        service = OnCallService(session)
        rotations = service.get_active_rotations(tenant_id)
        coverage = service.get_coverage_status(tenant_id)

        return jsonify({
            "tenant_id": tenant_id,
            "coverage": coverage,
            "active_rotations": rotations,
        }), 200
    finally:
        session.close()


@_idempotent_route("/on-call/schedule/<operator_id>", methods=["GET"])
@require_auth()
@require_tenant_access()
@require_resource_access("read:discrepancies", "operator_id")
def get_operator_schedule(operator_id: str):
    """Retrieve an operator's on-call schedule window."""
    tenant_id = request.args.get("tenant_id")
    days = min(max(request.args.get("days", 30, type=int), 1), 365)
    session = SessionLocal()

    try:
        service = OnCallService(session)
        schedule = service.get_operator_schedule(tenant_id, operator_id, days)
        return jsonify({
            "operator_id": operator_id,
            "tenant_id": tenant_id,
            "days": days,
            "schedule": schedule,
        }), 200
    finally:
        session.close()


@_idempotent_route("/on-call/bulk", methods=["POST"])
@require_auth("manage:on_call")
@require_tenant_access()
def bulk_create_on_call():
    """Bulk create multiple on-call schedule rotations."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    rotations_data = data.get("rotations", [])
    session = SessionLocal()

    try:
        service = OnCallService(session)
        result = service.bulk_create_rotations(tenant_id, rotations_data)
        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="bulk_create_on_call_rotations",
            details={"created": result.get("created", 0)},
        )
        return jsonify(result), 201
    finally:
        session.close()


# ============================================================================
# EMAIL NOTIFICATIONS
# ============================================================================

@_idempotent_route("/emails/reconciliation", methods=["POST"])
@require_auth("write:discrepancies")
@require_tenant_access()
def send_reconciliation_email():
    """Dispatch structured reconciliation report via email."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    recipient = data.get("recipient_email")
    report_data = data.get("report_data", {})
    session = SessionLocal()

    try:
        current_user = get_current_user()
        locale = resolve_email_locale(
            tenant_id,
            user_id=getattr(current_user, "user_id", None) or data.get("user_id") or request.args.get("user_id"),
        )
        result = email_service.send_reconciliation_report(
            session, tenant_id, recipient, report_data, locale=locale
        )
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="send_reconciliation_email",
            details={"recipient_present": bool(recipient)},
        )
        return jsonify(result), 200
    finally:
        session.close()


@_idempotent_route("/emails/escalation", methods=["POST"])
@require_auth("write:discrepancies")
@require_tenant_access()
def send_escalation_email():
    """Dispatch critical incident escalation alert via email."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    recipient = data.get("recipient_email")
    incident = data.get("incident_data", {})
    session = SessionLocal()

    try:
        current_user = get_current_user()
        locale = resolve_email_locale(
            tenant_id,
            user_id=getattr(current_user, "user_id", None) or data.get("user_id") or request.args.get("user_id"),
        )
        result = email_service.send_escalation_notification(
            session, tenant_id, recipient, incident, locale=locale
        )
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="send_escalation_email",
            details={
                "recipient_present": bool(recipient),
                "incident_id": incident.get("id") if isinstance(incident, dict) else None,
            },
        )
        return jsonify(result), 200
    finally:
        session.close()


@_idempotent_route("/emails/history", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def get_email_history():
    """Retrieve historical email notification delivery logs."""
    tenant_id = request.args.get("tenant_id")
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    session = SessionLocal()

    try:
        history = email_service.get_email_history(session, tenant_id, limit)
        return jsonify({
            "tenant_id": tenant_id,
            "emails": history,
        }), 200
    finally:
        session.close()


# ============================================================================
# ADVANCED SEARCH
# ============================================================================

@_idempotent_route("/search", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def advanced_search():
    """Execute advanced boolean text queries across discrepancies."""
    tenant_id = request.args.get("tenant_id")
    query = request.args.get("q", "")
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    offset = max(request.args.get("offset", 0, type=int), 0)
    session = SessionLocal()

    try:
        search = AdvancedSearchEngine(session)
        result = search.search(tenant_id, query, limit=limit, offset=offset)
        return jsonify(result), 200
    finally:
        session.close()


@_idempotent_route("/search/filters", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def search_filters():
    """Retrieve available filter facets for advanced search."""
    tenant_id = request.args.get("tenant_id")
    session = SessionLocal()

    try:
        search = AdvancedSearchEngine(session)
        filters = search.suggest_filters(tenant_id)
        return jsonify({
            "tenant_id": tenant_id,
            "available_filters": filters,
        }), 200
    finally:
        session.close()


@_idempotent_route("/search/structured", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def structured_search():
    """Execute structured filtering queries against reconciliation records."""
    tenant_id = request.args.get("tenant_id")
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    offset = max(request.args.get("offset", 0, type=int), 0)
    session = SessionLocal()

    try:
        search = AdvancedSearchEngine(session)
        result = search.search_by_filters(
            tenant_id=tenant_id,
            severity=request.args.get("severity"),
            status=request.args.get("status"),
            anomaly_type=request.args.get("anomaly_type"),
            resolved=request.args.get("resolved", type=lambda x: x.lower() == "true"),
            assignee=request.args.get("assignee"),
            days_back=min(max(request.args.get("days_back", 30, type=int), 1), 365),
            limit=limit,
            offset=offset,
        )
        return jsonify(result), 200
    finally:
        session.close()


# ============================================================================
# PUBLIC CUSTOMER-FACING ENDPOINTS
# ============================================================================

@_idempotent_route("/public/customers/<tenant_id>/reconciliations", methods=["GET"])
@require_auth("read:discrepancies")
@require_tenant_access()
def public_get_reconciliations(tenant_id: str):
    """Retrieve secure, tenant-scoped recent reconciliation outcomes."""
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    offset = max(request.args.get("offset", 0, type=int), 0)
    session = SessionLocal()

    try:
        q = (
            session.query(Discrepancy)
            .filter(Discrepancy.tenant_id == tenant_id)
            .order_by(Discrepancy.detected_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = q.all()
        return jsonify({
            "tenant_id": tenant_id,
            "count": len(rows),
            "reconciliations": [
                {
                    "id": r.id,
                    "trans_id": r.trans_id,
                    "anomaly_type": r.anomaly_type,
                    "status": r.status,
                    "severity": r.severity,
                    "details": r.details,
                    "detected_at": r.detected_at.isoformat() if r.detected_at else None,
                    "resolved": bool(r.resolved),
                }
                for r in rows
            ],
        }), 200
    finally:
        session.close()


@_idempotent_route("/public/customers/<tenant_id>/reports", methods=["GET"])
@require_auth("read:analytics")
@require_tenant_access()
def public_get_reports(tenant_id: str):
    """Retrieve generated financial discrepancy reports for a tenant."""
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    offset = max(request.args.get("offset", 0, type=int), 0)
    session = SessionLocal()

    try:
        q = (
            session.query(Report)
            .filter(Report.tenant_id == tenant_id)
            .order_by(Report.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = q.all()
        return jsonify({
            "tenant_id": tenant_id,
            "count": len(rows),
            "reports": [
                {
                    "id": r.id,
                    "report_type": r.report_type,
                    "period_start": r.period_start.isoformat() if r.period_start else None,
                    "period_end": r.period_end.isoformat() if r.period_end else None,
                    "status": r.status,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "content": r.content,
                }
                for r in rows
            ],
        }), 200
    finally:
        session.close()


# ============================================================================
# RATE LIMITED BULK OPERATIONS
# ============================================================================

@_idempotent_route("/bulk/assign", methods=["POST"])
@require_auth("bulk:operations")
@rate_limit(max_requests_per_minute=5, tokens_per_request=1, endpoint_name="bulk_assign")
@require_tenant_access()
def bulk_assign_incidents():
    """Bulk assign incidents securely with rate limiting and strict tenant scoping."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    incident_ids = data.get("incident_ids", [])
    assignee = data.get("assignee")
    session = SessionLocal()

    try:
        updated = 0
        skipped_ids = []
        for incident_id in incident_ids[:100]:  # Hard cap at 100 per request
            incident = _incident_belongs_to_tenant(session, incident_id, tenant_id)
            if incident:
                incident.assignee = assignee
                updated += 1
            else:
                skipped_ids.append(incident_id)

        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="bulk_assign_incidents",
            details={"updated": updated, "skipped_ids": skipped_ids, "assignee": assignee},
        )
        return jsonify({
            "updated": updated,
            "skipped_ids": skipped_ids,
            "rate_limit": get_rate_limit_status(),
        }), 200
    finally:
        session.close()


@_idempotent_route("/bulk/escalate", methods=["POST"])
@require_auth("bulk:operations")
@rate_limit(max_requests_per_minute=3, tokens_per_request=2, endpoint_name="bulk_escalate")
@require_tenant_access()
def bulk_escalate_incidents():
    """Bulk escalate incidents securely with rate limiting and strict tenant scoping."""
    data = request.json or {}
    tenant_id = data.get("tenant_id")
    incident_ids = data.get("incident_ids", [])
    session = SessionLocal()

    try:
        escalated = []
        skipped_ids = []
        engine_instance = EscalationEngine(session)

        for incident_id in incident_ids[:50]:  # Hard cap at 50 per request
            incident = _incident_belongs_to_tenant(session, incident_id, tenant_id)
            if incident:
                result = engine_instance.evaluate_and_escalate(tenant_id, incident)
                escalated.append(result)
            else:
                skipped_ids.append(incident_id)

        current_user = get_current_user()
        _record_action_audit(
            session,
            tenant_id=tenant_id,
            actor=getattr(current_user, "user_id", "system"),
            action="bulk_escalate_incidents",
            details={"escalated_count": len(escalated), "skipped_ids": skipped_ids},
        )
        return jsonify({
            "escalated": len(escalated),
            "details": escalated,
            "skipped_ids": skipped_ids,
            "rate_limit": get_rate_limit_status(),
        }), 200
    finally:
        session.close()


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"
    if debug_mode:
        logger.warning("Running with debug=True â€” never do this in production.")
    port = int(os.getenv("PORT", 5002))
    app.run(debug=debug_mode, host=os.getenv("PESAGUARD_BIND_HOST", "127.0.0.1"), port=port)
