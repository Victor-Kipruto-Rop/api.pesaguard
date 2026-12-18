"""Enterprise-grade Authentication and Role-Based Access Control (RBAC) for PesaGuard API.

Roles are defined once in ``AuthRBAC.ROLE_PERMISSIONS``: ``owner`` administers a tenant,
``super-admin`` administers the platform, ``analyst`` analyses tenant data, and ``auditor``
has read-only access. Legacy role names normalize to one of these canonical roles.

Access tokens expire after at most 15 minutes. Refresh tokens use persisted rotation state.
Auth Required: Default on; controlled via PESAGUARD_API_AUTH_REQUIRED
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from functools import wraps
from threading import Lock
from typing import Any

import jwt
from flask import g, has_request_context, jsonify, request
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    String,
    Text,
    and_,
    inspect,
    or_,
    text,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import declarative_base

from pesaguard.core.config.environment import (
    required_env,
    runtime_environment,
    validate_cloudflare_r2_environment,
    validate_daraja_callback_environment,
    validate_google_oidc_environment,
    validate_mpesa_credentials_environment,
    validate_payload_encryption_environment,
    validate_production_email_environment,
    validate_production_url_environment,
    validate_provider_encryption_environment,
    validate_trusted_proxy_environment,
)
from pesaguard.infrastructure.database import create_database_engine, create_session_factory

logger = logging.getLogger("pesaguard.auth_rbac")
_DEV_AUTH_BYPASS_ENV_NAMES = (
    "PESAGUARD_DEV_AUTH_BYPASS",
    "AUTH_BYPASS_DEV",
    "DEV_AUTH_BYPASS",
)
_DEV_AUTH_BYPASS_WARNING_EMITTED = False
_LOCAL_AUTH_BYPASS_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _record_security_event() -> None:
    try:
        from metrics import record_security_event
        record_security_event()
    except Exception:
        logger.debug("Unable to record authentication security metric", exc_info=True)

_INSECURE_DEV_SECRET = "pesaguard-secret-key-change-in-prod"


def _allow_insecure_development_secret() -> bool:
    """Permit the bootstrap signing secret only in explicit dev/test environments."""
    return (
        os.getenv("PESAGUARD_ALLOW_INSECURE_DEV_SECRET") == "1"
        and runtime_environment() in {"development", "test"}
    )


SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    if _allow_insecure_development_secret():
        SECRET_KEY = _INSECURE_DEV_SECRET
        logger.warning(
            "JWT_SECRET_KEY is not set â€” using an insecure dev secret because "
            "PESAGUARD_ALLOW_INSECURE_DEV_SECRET=1. Never use this in production."
        )
    else:
        raise RuntimeError(
            "JWT_SECRET_KEY environment variable is required and was not set. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\" "
            "and set it as JWT_SECRET_KEY."
        )
if len(SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError("JWT_SECRET_KEY must contain at least 32 bytes.")

ALGORITHM = "HS256"
JWT_ISSUER = os.getenv("JWT_ISSUER", "pesaguard")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "pesaguard-api")
FIRST_PLATFORM_OPERATOR_TENANT = "first-platform-operator"
_PLATFORM_OPERATOR_LOGIN_METHODS = frozenset({"password+mfa", "password+webauthn"})

TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
JWT_LEEWAY_SECONDS = 30
JWT_ACTIVE_KID = os.getenv("JWT_ACTIVE_KID", "current")
try:
    _configured_keys = json.loads(os.getenv("JWT_KEYS_JSON", "{}"))
except json.JSONDecodeError as exc:
    raise RuntimeError("JWT_KEYS_JSON must be a JSON object mapping key IDs to secrets.") from exc
if not isinstance(_configured_keys, dict) or any(not isinstance(kid, str) or not isinstance(secret, str) for kid, secret in _configured_keys.items()):
    raise RuntimeError("JWT_KEYS_JSON must be a JSON object mapping key IDs to secrets.")
JWT_KEYS = dict(_configured_keys) or {JWT_ACTIVE_KID: SECRET_KEY}
if JWT_ACTIVE_KID not in JWT_KEYS:
    raise RuntimeError("JWT_ACTIVE_KID must identify a configured JWT signing key.")
if any(len(secret.encode("utf-8")) < 32 for secret in JWT_KEYS.values()):
    raise RuntimeError("All configured JWT signing keys must contain at least 32 bytes.")
_JWT_REQUIRED_CLAIMS = [
    "exp",
    "iat",
    "nbf",
    "jti",
    "sub",
    "tenant_id",
    "type",
    "iss",
    "aud",
    "auth_version",
    "scope",
]
_REFRESH_TOKEN_REQUIRED_CLAIMS = [
    "exp",
    "iat",
    "jti",
    "user_id",
    "username",
    "tenant_id",
    "type",
    "iss",
    "aud",
    "auth_version",
    "family_id",
]
try:
    ACCESS_TOKEN_TTL_MINUTES = int(os.getenv("PESAGUARD_ACCESS_TOKEN_TTL_MINUTES", "15"))
except ValueError as exc:
    raise RuntimeError("PESAGUARD_ACCESS_TOKEN_TTL_MINUTES must be an integer from 1 to 15.") from exc
if not 1 <= ACCESS_TOKEN_TTL_MINUTES <= 15:
    raise RuntimeError("PESAGUARD_ACCESS_TOKEN_TTL_MINUTES must be an integer from 1 to 15.")


class AuthenticationUnavailable(RuntimeError):
    """Raised when authentication state cannot be verified safely."""


class RefreshTokenRotationInProgress(RuntimeError):
    """Raised when a same-device refresh token was just rotated by another request."""


def _valid_tenant_id(value: Any) -> bool:
    return isinstance(value, str) and bool(TENANT_ID_PATTERN.fullmatch(value))


def developer_scope_tenant_id(organization_id: str, project_id: str, environment_id: str) -> str:
    """Create the canonical Developer Platform tenant partition.

    The IDs must already use lowercase, hyphenated UUID spelling. The digest
    input is UTF-8("developer-platform:v1|<org>|<project>|<environment>").
    """
    try:
        canonical_ids = tuple(
            str(uuid.UUID(value))
            for value in (organization_id, project_id, environment_id)
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("Organization, project, and environment IDs must be UUIDs.") from exc
    if canonical_ids != (organization_id, project_id, environment_id):
        raise ValueError("Organization, project, and environment IDs must be canonical lowercase UUIDs.")
    scope = "developer-platform:v1|" + "|".join(canonical_ids)
    return "dp_" + hashlib.sha256(scope.encode("utf-8")).hexdigest()


def parse_bearer_token(header: str) -> str | None:
    """Parse one bearer token using the same rules across middleware layers."""
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1]


def _sanitize_revocation_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    if not isinstance(reason, str):
        raise ValueError("Revocation reason must be a string.")
    sanitized = "".join(char for char in reason if char in "\t\n" or ord(char) >= 32)
    return sanitized[:512]


def _jwt_signing_key() -> str:
    return JWT_KEYS[JWT_ACTIVE_KID]


def _jwt_verification_key(token: str) -> str:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise
    kid = header.get("kid", JWT_ACTIVE_KID)
    key = JWT_KEYS.get(kid)
    if not key:
        raise jwt.InvalidTokenError("Unknown JWT key ID")
    return key


def session_policy_for_roles(roles: list[str], trusted_device: bool = False) -> dict[str, int | str]:
    """Return server-enforced idle and absolute limits for a persisted session."""
    if trusted_device:
        return {
            "session_type": "trusted_device",
            "idle_timeout_seconds": _session_policy_limit(
                "PESAGUARD_SESSION_TRUSTED_IDLE_TIMEOUT_HOURS",
                7 * 24,
                maximum=30 * 24,
            ) * 60 * 60,
            "absolute_lifetime_seconds": _session_policy_limit(
                "PESAGUARD_SESSION_TRUSTED_ABSOLUTE_TIMEOUT_DAYS",
                30,
                maximum=30,
            ) * 24 * 60 * 60,
        }

    privileged_roles = {"owner", "super-admin"}
    normalized_roles = set(AuthRBAC._normalize_roles_for_token(roles)) if roles else set()
    if normalized_roles.intersection(privileged_roles):
        return {
            "session_type": "administrator",
            "idle_timeout_seconds": _session_policy_limit(
                "PESAGUARD_SESSION_ADMIN_IDLE_TIMEOUT_MINUTES",
                15,
                maximum=15,
            ) * 60,
            "absolute_lifetime_seconds": _session_policy_limit(
                "PESAGUARD_SESSION_ADMIN_ABSOLUTE_TIMEOUT_HOURS",
                8,
                maximum=8,
            ) * 60 * 60,
        }
    return {
        "session_type": "standard",
        "idle_timeout_seconds": _session_policy_limit(
            "PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES",
            30,
            maximum=30,
        ) * 60,
        "absolute_lifetime_seconds": _session_policy_limit(
            "PESAGUARD_SESSION_STANDARD_ABSOLUTE_TIMEOUT_HOURS",
            12,
            maximum=12,
        ) * 60 * 60,
    }


def _session_policy_limit(name: str, default: int, maximum: int) -> int:
    raw_value = os.getenv(name)
    if raw_value is None and name == "PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES":
        raw_value = os.getenv("PESAGUARD_SESSION_IDLE_TIMEOUT_MINUTES")
    if raw_value is None:
        return default
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer from 1 to {maximum}.") from exc
    if not 1 <= value <= maximum:
        raise RuntimeError(f"{name} must be an integer from 1 to {maximum}.")
    return value


def _as_utc_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Persisted session timestamp is invalid.") from exc
    if not isinstance(value, datetime):
        raise ValueError("Persisted session timestamp is invalid.")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _session_is_active(
    session_id: str | None,
    user_id: str,
    tenant_id: str,
    organization_id: str | None = None,
) -> bool:
    if not session_id:
        # Production and staging user tokens must be tied to persisted session
        # state so revocation and idle/absolute expiry cannot be bypassed by
        # omitting the session claim. Machine principals are handled separately.
        return runtime_environment() not in {"production", "staging"}
    if not isinstance(session_id, str):
        return False
    _ensure_revocation_store_ready()
    session = _RevocationSession()
    try:
        row = session.execute(
            text("SELECT active, state, issued_at, last_activity_at, expires_at, absolute_expires_at, organization_id, session_metadata FROM user_sessions WHERE id = :session_id AND user_id = :user_id AND tenant_id = :tenant_id"),
            {"session_id": session_id, "user_id": user_id, "tenant_id": tenant_id},
        ).first()
        if not row or not row[0] or (row[1] or "ACTIVE") != "ACTIVE":
            return False
        if organization_id is not None and row[6] != organization_id:
            return False
        now = datetime.now(UTC)
        issued_at = _as_utc_datetime(row[2])
        last_activity = _as_utc_datetime(row[3])
        expires_at = _as_utc_datetime(row[4])
        absolute_expires_at = _as_utc_datetime(row[5])
        metadata = row[7] if isinstance(row[7], dict) else {}
        saved_policy = metadata.get("session_policy")
        if (
            isinstance(saved_policy, dict)
            and isinstance(saved_policy.get("idle_timeout_seconds"), int)
            and isinstance(saved_policy.get("absolute_lifetime_seconds"), int)
        ):
            policy = saved_policy
        else:
            stored_roles = metadata.get("roles", [])
            policy = session_policy_for_roles(stored_roles if isinstance(stored_roles, list) else [])
        idle_timeout = timedelta(seconds=policy["idle_timeout_seconds"])
        policy_absolute_expiry = None
        if issued_at is not None:
            policy_absolute_expiry = issued_at + timedelta(seconds=policy["absolute_lifetime_seconds"])
        aware_absolute_expiry = absolute_expires_at
        if policy_absolute_expiry is not None:
            if aware_absolute_expiry is None or policy_absolute_expiry < aware_absolute_expiry:
                aware_absolute_expiry = policy_absolute_expiry
        expired = (
            (expires_at is not None and expires_at <= now)
            or (aware_absolute_expiry is not None and aware_absolute_expiry <= now)
            or (last_activity is not None and last_activity + idle_timeout <= now)
        )
        if expired:
            session.execute(
                text("UPDATE user_sessions SET active = false, state = 'EXPIRED' WHERE id = :session_id AND user_id = :user_id AND tenant_id = :tenant_id AND state = 'ACTIVE'"),
                {"session_id": session_id, "user_id": user_id, "tenant_id": tenant_id},
            )
            session.commit()
            return False
        return True
    except Exception as exc:
        session.rollback()
        # Legacy bootstrap schemas are tolerated only for local development/tests.
        # Production and staging must fail closed if lifecycle columns or session
        # state cannot be read; otherwise a migration error could bypass expiry
        # and idle-timeout enforcement.
        if runtime_environment() not in {"production", "staging"}:
            try:
                legacy_row = session.execute(
                    text("SELECT active FROM user_sessions WHERE id = :session_id AND user_id = :user_id AND tenant_id = :tenant_id"),
                    {"session_id": session_id, "user_id": user_id, "tenant_id": tenant_id},
                ).first()
                return bool(legacy_row and legacy_row[0])
            except Exception:
                session.rollback()
        raise AuthenticationUnavailable("Session state is unavailable") from exc
    finally:
        session.close()


def _account_authorization_version(
    user_id: str,
    tenant_id: str,
    database_session=None,
) -> int:
    _ensure_revocation_store_ready()
    owns_session = database_session is None
    session = database_session or _RevocationSession()
    try:
        row = session.execute(
            text("SELECT authorization_version FROM user_accounts WHERE id = :user_id AND tenant_id = :tenant_id"),
            {"user_id": user_id, "tenant_id": tenant_id},
        ).first()
        return int(row[0]) if row else 1
    except Exception as exc:
        if owns_session:
            session.rollback()
        raise AuthenticationUnavailable("Account authorization state is unavailable") from exc
    finally:
        if owns_session:
            session.close()


def _account_authorization_context(
    user_id: str,
    tenant_id: str,
    authorization_version: Any,
    token_organization_id: Any = None,
) -> dict[str, Any] | None:
    _ensure_revocation_store_ready()
    session = _RevocationSession()
    try:
        try:
            from pesaguard_backend_pipeline.models import (
                Organization,
                OrganizationMembership,
                UserAccount,
            )
        except ImportError:
            from pesaguard_backend_pipeline.models import Organization, OrganizationMembership, UserAccount

        account = session.query(
            UserAccount.status,
            UserAccount.authorization_version,
            UserAccount.attributes,
        ).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        if (
            account is None
            or account.status != "active"
            or int(account.authorization_version) != authorization_version
        ):
            return None
        attributes = account.attributes
        context = dict(attributes) if isinstance(attributes, dict) else {}
        organization_id = token_organization_id
        if not isinstance(organization_id, str) or not organization_id.strip():
            organization_id = context.get("organization_id")
        if isinstance(organization_id, str) and organization_id.strip():
            active_membership = session.query(OrganizationMembership.role).join(
                Organization,
                and_(
                    Organization.id == OrganizationMembership.organization_id,
                    Organization.tenant_id == OrganizationMembership.tenant_id,
                ),
            ).filter(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.tenant_id == tenant_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.active.is_(True),
            ).first()
            if active_membership is None:
                context["organization_id"] = None
                context.pop("organization_role", None)
                context["_organization_membership_valid"] = False
            else:
                context["organization_id"] = organization_id
                context["organization_role"] = active_membership.role
                context["_organization_membership_valid"] = True
        else:
            context["_organization_membership_valid"] = None
        return context
    except Exception as exc:
        session.rollback()
        raise AuthenticationUnavailable("Account authorization state is unavailable") from exc
    finally:
        session.close()


def _account_is_active_and_current(user_id: str, tenant_id: str, authorization_version: Any) -> bool:
    return _account_authorization_context(user_id, tenant_id, authorization_version) is not None


def auth_required() -> bool:
    """Require API authentication in staging and production regardless of overrides."""
    environment = runtime_environment()
    if environment in {"production", "staging"}:
        return True
    return os.getenv("PESAGUARD_API_AUTH_REQUIRED", "1") == "1"


def dev_auth_bypass_configured() -> bool:
    """Return whether an explicit development auth-bypass flag is enabled."""
    configured = [
        os.getenv(name, "").strip().lower()
        for name in _DEV_AUTH_BYPASS_ENV_NAMES
        if os.getenv(name, "").strip()
    ]
    invalid = [value for value in configured if value not in {
        "1", "true", "yes", "on", "0", "false", "no", "off",
    }]
    if invalid:
        raise RuntimeError("Development auth bypass flags must use a boolean value")
    enabled = [value in {"1", "true", "yes", "on"} for value in configured]
    if any(enabled) and not all(enabled):
        raise RuntimeError("Conflicting development auth bypass flags are set")
    return bool(enabled and enabled[0])


def _is_local_auth_bypass_host(value: str) -> bool:
    from urllib.parse import urlsplit

    candidate = value.strip()
    if not candidate:
        return False
    try:
        parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    except ValueError:
        return False
    hostname = (parsed.hostname or "").rstrip(".").lower()
    return hostname in _LOCAL_AUTH_BYPASS_HOSTS


def assert_dev_auth_bypass_configuration() -> bool:
    """Fail closed unless the explicit bypass is configured for local development."""
    global _DEV_AUTH_BYPASS_WARNING_EMITTED

    if not dev_auth_bypass_configured():
        return False
    if runtime_environment() != "development":
        raise RuntimeError(
            "Development auth bypass is permitted only when the application environment is development"
        )

    local_origin_settings = (
        "PESAGUARD_API_URL",
        "PESAGUARD_PUBLIC_API_BASE_URL",
        "PESAGUARD_APP_URL",
        "PESAGUARD_WEBAUTHN_ORIGIN",
        "PESAGUARD_WEBAUTHN_RP_ID",
        "PESAGUARD_ALLOWED_ORIGIN",
        "PESAGUARD_COOKIE_DOMAIN",
    )
    non_local_settings = [
        name
        for name in local_origin_settings
        if os.getenv(name, "").strip()
        and not _is_local_auth_bypass_host(os.getenv(name, ""))
    ]
    if non_local_settings:
        raise RuntimeError(
            "Development auth bypass requires localhost API, app, WebAuthn, and cookie settings"
        )

    if not _DEV_AUTH_BYPASS_WARNING_EMITTED:
        logger.warning("DEV AUTH BYPASS ACTIVE - DO NOT USE IN PRODUCTION")
        _DEV_AUTH_BYPASS_WARNING_EMITTED = True
    return True


def dev_auth_bypass_active_for_request() -> bool:
    """Allow bypass only for anonymous requests addressed to a local origin."""
    if not assert_dev_auth_bypass_configuration() or not has_request_context():
        return False
    if not _is_local_auth_bypass_host(request.host):
        return False
    forwarded_host = request.headers.get("X-Forwarded-Host", "").strip()
    if forwarded_host and not _is_local_auth_bypass_host(forwarded_host):
        return False
    origin = request.headers.get("Origin", "").strip()
    if origin and not _is_local_auth_bypass_host(origin):
        return False
    return not any((
        request.headers.get("Authorization", "").strip(),
        request.headers.get("X-API-Key", "").strip(),
        request.cookies.get("pesaguard_session", "").strip(),
    ))


def trusted_cookie_auth_origin(origin: str | None = None) -> bool:
    """Check a cookie-authenticated request against the configured browser origins."""
    if not has_request_context():
        return False
    candidate = (origin if origin is not None else request.headers.get("Origin", "")).strip()
    if not candidate:
        return False
    allowed_origins = {
        item.strip()
        for item in os.getenv(
            "PESAGUARD_CORS_ALLOWED_ORIGINS",
            "https://app.pesaguard.co.ke,https://admin.pesaguard.co.ke",
        ).split(",")
        if item.strip()
    }
    legacy_origin = os.getenv("PESAGUARD_ALLOWED_ORIGIN", "").strip()
    if legacy_origin:
        allowed_origins.add(legacy_origin)
    return candidate in allowed_origins


def assert_auth_configuration() -> None:
    """Reject an explicitly disabled API auth policy in production."""
    assert_dev_auth_bypass_configuration()
    environment = runtime_environment()
    if environment == "production" and os.getenv("PESAGUARD_API_AUTH_REQUIRED") != "1":
        raise RuntimeError("PESAGUARD_API_AUTH_REQUIRED must be enabled in production")
    validate_google_oidc_environment(required=environment in {"production", "staging"})
    validate_mpesa_credentials_environment(required=environment in {"production", "staging"})
    validate_payload_encryption_environment(
        required=environment in {"production", "staging"}
    )
    validate_provider_encryption_environment(
        required=environment in {"production", "staging"}
    )
    validate_trusted_proxy_environment(
        required=environment in {"production", "staging"}
    )
    validate_daraja_callback_environment(
        required=environment in {"production", "staging"},
        production=environment == "production",
    )
    validate_cloudflare_r2_environment(
        required=environment in {"production", "staging"}
    )
    if environment == "production":
        validate_production_url_environment()
        validate_production_email_environment()


assert_dev_auth_bypass_configuration()

# ----------------------------------------------------------------------------
# Distributed Database Token Revocation Store
# ----------------------------------------------------------------------------
_RevocationBase = declarative_base()


class RevokedToken(_RevocationBase):
    __tablename__ = "revoked_tokens"

    jti = Column(String, primary_key=True)
    revoked_at = Column(DateTime, default=lambda: datetime.now(UTC), nullable=False)
    reason = Column(Text, nullable=True)


class RefreshTokenRecord(_RevocationBase):
    """Persisted refresh-token state used for rotation and reuse detection."""

    __tablename__ = "refresh_token_records"

    jti = Column(String, primary_key=True)
    token_hash = Column(String, nullable=False, unique=True, index=True)
    family_id = Column(String, nullable=False, index=True)
    user_id = Column(String, nullable=False)
    username = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    session_id = Column(String, nullable=True)
    device_id = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    ip_address = Column(String, nullable=True)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    family_revoked = Column(Boolean, nullable=False, default=False)


def _refresh_rotation_grace_is_valid(
    record: RefreshTokenRecord,
    payload: dict[str, Any],
    *,
    device_id: str | None,
    user_agent: str | None,
    ip_address: str | None,
) -> bool:
    try:
        grace_seconds = min(10, max(0, int(os.getenv("PESAGUARD_REFRESH_ROTATION_GRACE_SECONDS", "5"))))
    except ValueError:
        grace_seconds = 5
    used_at = record.used_at
    if grace_seconds == 0 or used_at is None or record.family_revoked:
        return False
    if used_at.tzinfo is None:
        used_at = used_at.replace(tzinfo=UTC)
    elapsed = (datetime.now(UTC) - used_at).total_seconds()
    if elapsed < 0 or elapsed > grace_seconds:
        return False

    expires_at = payload.get("exp")
    if not isinstance(expires_at, (int, float)) or expires_at + JWT_LEEWAY_SECONDS < datetime.now(UTC).timestamp():
        return False

    if record.device_id:
        if device_id:
            if not hmac.compare_digest(record.device_id, device_id):
                return False
        elif not record.user_agent or not user_agent or not hmac.compare_digest(record.user_agent, user_agent):
            return False
    if record.user_agent and (
        not user_agent or not hmac.compare_digest(record.user_agent, user_agent)
    ):
        return False
    if record.ip_address and (
        not ip_address or not hmac.compare_digest(record.ip_address, ip_address)
    ):
        return False
    return True


_revocation_engine = None
_RevocationSession = None
_revocation_init_lock = Lock()
_revocation_store_checked = False


def configure_revocation_store(engine, session_factory) -> None:
    """Bind authentication state to the application's primary database session."""
    global _revocation_engine, _RevocationSession, _revocation_store_checked
    with _revocation_init_lock:
        _revocation_engine = engine
        _RevocationSession = session_factory
        _revocation_store_checked = False


def _ensure_revocation_store_ready() -> None:
    """Initialize the revocation store only after its migration has run."""
    global _revocation_engine, _RevocationSession, _revocation_store_checked
    if _RevocationSession is not None and _revocation_store_checked:
        return

    with _revocation_init_lock:
        if _RevocationSession is not None and _revocation_store_checked:
            return
        try:
            if _RevocationSession is None:
                database_url = required_env("DATABASE_URL")
                engine = create_database_engine(
                    database_url,
                    pool_size=5,
                    max_overflow=10,
                    connect_timeout=None,
                    sqlite_pool_mode="static_memory",
                )
                try:
                    from metrics import instrument_engine_query_timing
                    instrument_engine_query_timing(engine)
                except Exception:
                    logger.debug("Revocation store engine query timing instrumentation skipped.", exc_info=True)
                _revocation_engine = engine
                _RevocationSession = create_session_factory(engine)
            engine = _revocation_engine
            required_tables = {"revoked_tokens", "refresh_token_records", "user_accounts"}
            missing_tables = {
                table_name for table_name in required_tables
                if not inspect(engine).has_table(table_name)
            }
            if missing_tables:
                raise RuntimeError(
                    "Required authentication tables are missing; run database migrations: "
                    + ", ".join(sorted(missing_tables))
                )
            _revocation_store_checked = True
        except Exception as exc:
            raise AuthenticationUnavailable("Authentication state is unavailable") from exc


class User:
    """Represents an authenticated user principal with roles and computed permissions."""

    def __init__(
        self,
        user_id: str,
        username: str,
        tenant_id: str,
        roles: list[str],
        permissions: list[str],
        organization_id: str | None = None,
        organization_id_explicit: bool = False,
        session_id: str | None = None,
        principal_type: str = "user",
        api_key_ip_allowlist: list[str] | None = None,
        email_verified: bool | None = None,
        onboarding_completed: bool | None = None,
    ):
        self.user_id = user_id
        self.username = username
        self.tenant_id = tenant_id
        self.organization_id = organization_id
        self.organization_id_explicit = organization_id_explicit
        self.roles = roles
        self.permissions = permissions
        self.session_id = session_id
        self.principal_type = principal_type
        self.api_key_ip_allowlist = api_key_ip_allowlist or []
        self.email_verified = email_verified
        self.onboarding_completed = onboarding_completed


def dev_auth_bypass_principal() -> User:
    """Create the deterministic, full-access identity used only by local bypass requests."""
    tenant_id = os.getenv("PESAGUARD_DEV_AUTH_TENANT_ID", "default").strip()
    if not TENANT_ID_PATTERN.fullmatch(tenant_id):
        raise RuntimeError("PESAGUARD_DEV_AUTH_TENANT_ID has an invalid format")
    permissions = {
        permission
        for role_permissions in AuthRBAC.ROLE_PERMISSIONS.values()
        for permission in role_permissions
    }
    permissions.add("manage:all_tenants")
    return User(
        user_id="dev-admin",
        username="dev-admin",
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=sorted(permissions),
        principal_type="dev_user",
        email_verified=True,
        onboarding_completed=True,
    )


class IdentityAccessService:
    """Simple identity-factory used by external IdP integrations and policy enforcement."""

    @staticmethod
    def create_principal(
        user_id: str,
        username: str,
        tenant_id: str,
        roles: list[str] | None = None,
        permissions: list[str] | None = None,
        attributes: dict[str, Any] | None = None,
        organization_id: str | None = None,
    ) -> User:
        normalized_roles = []
        for role in (roles or []):
            if not isinstance(role, str):
                raise ValueError("Roles must contain only strings.")
            normalized = AuthRBAC.normalize_role_name(role)
            if normalized is None:
                raise ValueError(f"Unknown role: {role}")
            if normalized not in normalized_roles:
                normalized_roles.append(normalized)
        if not normalized_roles:
            normalized_roles = ["auditor"]

        role_permissions = set(AuthRBAC._get_permissions_for_roles(normalized_roles))
        if permissions is None:
            trusted_permissions = sorted(role_permissions)
        else:
            if not isinstance(permissions, list) or not all(isinstance(permission, str) for permission in permissions):
                raise ValueError("Permissions must be a list of permission strings.")
            trusted_permissions = sorted(role_permissions.intersection(set(permissions)))

        return User(
            user_id=user_id,
            username=username,
            tenant_id=tenant_id,
            roles=normalized_roles,
            permissions=trusted_permissions,
            organization_id=organization_id,
        )


class AuthRBAC:
    """Authentication, JWT lifecycle, and Role-Based Access Control manager."""

    ACCESS_TOKEN_TTL_MINUTES = ACCESS_TOKEN_TTL_MINUTES
    ROLE_ALIASES = {
        "accountant": "analyst",
        "admin": "owner",
        "administrator": "owner",
        "finance": "analyst",
        "finance-officer": "analyst",
        "finance-manager": "analyst",
        "compliance-officer": "auditor",
        "risk-investigator": "analyst",
        "security-admin": "owner",
        "organization-admin": "owner",
        "org-admin": "owner",
        "organization-manager": "analyst",
        "org-manager": "analyst",
        "department-admin": "analyst",
        "readonly": "auditor",
        "read-only": "auditor",
        "customer-user": "auditor",
        "viewer": "auditor",
        "workspace-admin": "owner",
        "workspace-owner": "owner",
        "platform-admin": "super-admin",
        "platform_admin": "super-admin",
        "superadmin": "super-admin",
        "operator": "analyst",
        "operations": "analyst",
    }

    _TENANT_ADMIN_PERMISSIONS = (
        "read:discrepancies",
        "read:transactions",
        "write:imports",
        "manage:expected_payments",
        "write:discrepancies",
        "review:discrepancies",
        "write:investigation_notes",
        "execute:reconciliation",
        "resolve:discrepancies",
        "delete:discrepancies",
        "read:analytics",
        "write:escalation_rules",
        "read:settings",
        "write:settings",
        "manage:webhooks",
        "manage:users",
        "manage:on_call",
        "manage:settings",
        "manage:organizations",
        "manage:teams",
        "manage:departments",
        "manage:billing",
        "manage:providers",
        "read:providers",
        "read:usage",
        "bulk:operations",
        "read:metrics",
        "send:communications",
        "read:communications",
        "read:team_directory",
        "read:organization_documents",
        "generate:reports",
        "read:audit_logs",
        "export:communications",
        "manage:api_keys",
        "manage:mfa",
        "manage:tenant_isolation",
        "manage:security",
    )

    _ANALYSIS_PERMISSIONS = [
        "read:discrepancies", "read:transactions", "read:analytics",
        "read:settings", "read:providers", "read:usage", "read:metrics",
        "read:reports", "read:revenue", "read:communications",
        "read:team_directory", "generate:reports",
    ]
    _AUDIT_PERMISSIONS = [
        *_ANALYSIS_PERMISSIONS,
        "read:audit_logs",
        "read:organization_documents",
        "read:communications",
    ]
    ROLE_PERMISSIONS: dict[str, list[str]] = {
        "super-admin": [*_TENANT_ADMIN_PERMISSIONS, "delete:discrepancies", "manage:all_tenants", "read:audit_logs"],
        "owner": list(_TENANT_ADMIN_PERMISSIONS),
        "analyst": [
            *_ANALYSIS_PERMISSIONS,
            "execute:reconciliation",
            "review:discrepancies",
            "write:investigation_notes",
        ],
        "auditor": list(_AUDIT_PERMISSIONS),
    }

    @classmethod
    def normalize_role_name(cls, role: str | None) -> str | None:
        """Canonicalize names like "Customer User" or "customer-user" into internal names."""
        if role is None:
            return None
        normalized = str(role).strip().lower().replace(" ", "-").replace("_", "-")
        normalized = normalized.replace("/", "-")
        normalized = cls.ROLE_ALIASES.get(normalized, normalized)
        return normalized if normalized in cls.ROLE_PERMISSIONS else None

    @classmethod
    def has_role(cls, principal: Any, expected_role: str) -> bool:
        """Check a principal's role using the canonical role aliases."""
        expected = cls.normalize_role_name(expected_role)
        roles = getattr(principal, "roles", ()) or ()
        if expected is None or not isinstance(roles, (list, tuple, set, frozenset)):
            return False
        return any(cls.normalize_role_name(role) == expected for role in roles)

    @classmethod
    def normalize_roles(cls, roles: Any) -> set[str]:
        """Normalize recognized role names and discard malformed or unknown values."""
        if not isinstance(roles, (list, tuple, set, frozenset)):
            return set()
        return {
            normalized
            for role in roles
            if isinstance(role, str)
            if (normalized := cls.normalize_role_name(role)) is not None
        }

    @classmethod
    def has_permission_for_roles(cls, roles: Any, required_permission: str) -> bool:
        """Check a permission against canonical role definitions, ignoring stored snapshots."""
        normalized_roles = cls.normalize_roles(roles)
        return required_permission in cls._get_permissions_for_roles(sorted(normalized_roles))

    @classmethod
    def _normalize_roles_for_token(cls, roles: list[str]) -> list[str]:
        if not isinstance(roles, list) or not roles:
            raise ValueError("Roles must be a non-empty list.")
        normalized_roles = []
        for role in roles:
            if not isinstance(role, str):
                raise ValueError("Roles must contain only strings.")
            normalized = cls.normalize_role_name(role)
            if normalized is None:
                raise ValueError(f"Unknown role: {role}")
            if normalized not in normalized_roles:
                normalized_roles.append(normalized)
        return normalized_roles

    @staticmethod
    def normalize_machine_scopes(scopes: list[str]) -> list[str]:
        """Normalize machine scopes against the least-privilege registry.

        Deny by default, split by failure class:

        - REJECTED (raises ValueError): malformed input, wildcards, internal
          and privileged namespaces, machine-denied privileges, and scopes
          absent from Core's customer scope registry.
        """
        if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
            raise ValueError("Machine scopes must be a list of strings.")
        if not scopes:
            raise ValueError("Machine scopes must be a non-empty list.")
        try:
            from pesaguard_backend_pipeline.authorization_policy import (
                CORE_PERMISSIONS,
                MACHINE_DENIED,
                is_forbidden_customer_scope,
            )
        except ImportError:
            from authorization_policy import (
                CORE_PERMISSIONS,
                MACHINE_DENIED,
                is_forbidden_customer_scope,
            )
        normalized = set()
        for scope in scopes:
            value = scope.strip()
            if not value or value.count(":") != 1:
                raise ValueError("Machine scopes must use resource:action or action:resource form.")
            left, right = (part.strip() for part in value.split(":", 1))
            if not left or not right:
                raise ValueError("Machine scopes must use resource:action or action:resource form.")
            route_ordered = f"{left}:{right}"
            reverse_ordered = f"{right}:{left}"
            for candidate in (route_ordered, reverse_ordered):
                if is_forbidden_customer_scope(candidate):
                    raise ValueError(
                        f"Machine scope is not grantable to customers: {candidate}"
                    )
                if candidate in MACHINE_DENIED:
                    raise ValueError(
                        f"Machine scope is restricted to human roles: {candidate}"
                    )
            chosen = route_ordered if route_ordered in CORE_PERMISSIONS else (
                reverse_ordered if reverse_ordered in CORE_PERMISSIONS else None)
            if chosen is None:
                raise ValueError("Machine scope is not present in Core's customer scope registry.")
            normalized.add(chosen)
        return sorted(normalized)

    @classmethod
    def generate_machine_access_token(
        cls,
        principal_id: str,
        principal_type: str,
        tenant_id: str,
        authorization_version: int,
        scopes: list[str],
    ) -> str:
        """Issue a short-lived access token for a persisted service or API-client identity."""
        if principal_type not in {"service", "api_client"}:
            raise ValueError("Unsupported machine principal type.")
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id must be a non-empty string.")
        if not _valid_tenant_id(tenant_id):
            raise ValueError("tenant_id must match the configured tenant ID format.")
        permissions = cls.normalize_machine_scopes(scopes)
        now = datetime.now(UTC)
        payload = {
            "type": "access",
            "principal_type": principal_type,
            "principal_id": principal_id,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "sub": principal_id,
            "user_id": principal_id,
            "username": f"{principal_type}:{principal_id}",
            "tenant_id": tenant_id,
            "auth_version": int(authorization_version),
            "jti": str(uuid.uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=ACCESS_TOKEN_TTL_MINUTES),
            "scope": " ".join(permissions),
            "permissions": permissions,
            "roles": [],
        }
        return jwt.encode(payload, _jwt_signing_key(), algorithm=ALGORITHM, headers={"kid": JWT_ACTIVE_KID})

    @classmethod
    def _verify_machine_principal(
        cls,
        principal_type: str,
        principal_id: str,
        tenant_id: str,
        authorization_version: Any,
        token_permissions: Any,
    ) -> User | None:
        """Resolve current machine-identity status and scopes for every authenticated request."""
        if not isinstance(token_permissions, list) or not all(
            isinstance(permission, str) for permission in token_permissions
        ):
            return None
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            try:
                from pesaguard_backend_pipeline.models import (
                    ApiClientIdentity,
                    Organization,
                    ServiceIdentity,
                )
            except ImportError:
                from pesaguard_backend_pipeline.models import (
                    ApiClientIdentity,
                    Organization,
                    ServiceIdentity,
                )

            organization_id = None
            if principal_type == "service":
                record = session.query(ServiceIdentity).filter_by(
                    id=principal_id, tenant_id=tenant_id, status="active"
                ).first()
                if record is None or record.authorization_version != authorization_version:
                    return None
                current_scopes = record.scopes or []
                attributes = record.attributes or {}
                if not isinstance(attributes, dict):
                    return None
                organization_id = attributes.get("organization_id")
            elif principal_type == "api_client":
                record = session.query(ApiClientIdentity).filter_by(
                    id=principal_id, tenant_id=tenant_id, status="active"
                ).first()
                if record is None:
                    return None
                attributes = record.attributes or {}
                if not isinstance(attributes, dict):
                    return None
                if int(attributes.get("authorization_version", 1)) != authorization_version:
                    return None
                current_scopes = record.scopes or []
                organization_id = attributes.get("organization_id")
                if record.service_identity_id:
                    service = session.query(ServiceIdentity).filter_by(
                        id=record.service_identity_id, tenant_id=tenant_id, status="active"
                    ).first()
                    if service is None:
                        return None
                    current_scopes = sorted(set(current_scopes).intersection(service.scopes or []))
                    service_attributes = service.attributes or {}
                    if not isinstance(service_attributes, dict):
                        return None
                    service_organization_id = service_attributes.get("organization_id")
                    if (
                        organization_id
                        and service_organization_id
                        and organization_id != service_organization_id
                    ):
                        return None
                    organization_id = organization_id or service_organization_id
            else:
                return None
            if organization_id is not None:
                if not isinstance(organization_id, str) or not organization_id.strip():
                    return None
                organization_id = organization_id.strip()
                organization = session.query(Organization.id).filter_by(
                    id=organization_id,
                    tenant_id=tenant_id,
                    status="active",
                ).one_or_none()
                if organization is None:
                    return None
            allowed_permissions = set(cls.normalize_machine_scopes(current_scopes))
            permissions = sorted(set(token_permissions).intersection(allowed_permissions))
            if set(token_permissions) != set(permissions):
                return None
            principal = User(
                user_id=principal_id,
                username=f"{principal_type}:{principal_id}",
                tenant_id=tenant_id,
                roles=[],
                permissions=permissions,
                organization_id=organization_id,
                organization_id_explicit=bool(organization_id),
                principal_type=principal_type,
            )
            principal.permissions = sorted(
                set(principal.permissions).union(cls._assigned_role_permissions(principal))
            )
            return principal
        except (TypeError, ValueError):
            logger.warning("Machine identity has invalid authorization state", exc_info=True)
            return None
        except Exception as exc:
            session.rollback()
            logger.exception("Failed to verify machine identity status")
            raise AuthenticationUnavailable("Machine identity authentication is unavailable") from exc
        finally:
            session.close()

    @classmethod
    def generate_token(
        cls,
        user_id: str,
        username: str,
        tenant_id: str,
        roles: list[str],
        session_id: str | None = None,
        organization_id: str | None = None,
        email_verified: bool | None = None,
        onboarding_completed: bool | None = None,
        database_session=None,
    ) -> str:
        """Generate a short-lived access JWT with explicit security claims and minimal payload data."""
        if runtime_environment() in {"production", "staging"} and not (
            isinstance(session_id, str) and session_id.strip()
        ):
            raise ValueError("session_id is required for user access tokens in staging and production.")
        if not _valid_tenant_id(tenant_id):
            raise ValueError("tenant_id must match the configured tenant ID format.")
        authorization_version = _account_authorization_version(
            user_id,
            tenant_id,
            database_session=database_session,
        )
        normalized_roles = cls._normalize_roles_for_token(roles)
        permissions = cls._get_permissions_for_roles(normalized_roles)
        now = datetime.now(UTC)
        jti = str(uuid.uuid4())
        token_scope = " ".join(sorted(permissions))
        payload = {
            "type": "access",
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "sub": user_id,
            "auth_version": authorization_version,
            "user_id": user_id,
            "tenant_id": tenant_id,
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=ACCESS_TOKEN_TTL_MINUTES),
            "scope": token_scope,
        }
        if organization_id:
            payload["organization_id"] = str(organization_id)
        if email_verified is not None:
            payload["email_verified"] = bool(email_verified)
        if onboarding_completed is not None:
            payload["onboarding_completed"] = bool(onboarding_completed)
        if session_id:
            payload["session_id"] = str(session_id)
        if username:
            payload["username"] = username
        if normalized_roles:
            payload["roles"] = normalized_roles
        if permissions:
            payload["permissions"] = permissions
        return jwt.encode(payload, _jwt_signing_key(), algorithm=ALGORITHM, headers={"kid": JWT_ACTIVE_KID})

    @classmethod
    def generate_refresh_token(
        cls,
        user_id: str,
        username: str,
        tenant_id: str,
        roles: list[str],
        session_id: str | None = None,
        organization_id: str | None = None,
        family_id: str | None = None,
        device_id: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
        email_verified: bool | None = None,
        onboarding_completed: bool | None = None,
        database_session=None,
    ) -> str:
        """Generate and persist a refresh token in a revocable token family."""
        if not _valid_tenant_id(tenant_id):
            raise ValueError("tenant_id must match the configured tenant ID format.")
        authorization_version = _account_authorization_version(
            user_id,
            tenant_id,
            database_session=database_session,
        )
        normalized_roles = cls._normalize_roles_for_token(roles)
        permissions = cls._get_permissions_for_roles(normalized_roles)
        now = datetime.now(UTC)
        token_jti = str(uuid.uuid4())
        token_family_id = family_id or str(uuid.uuid4())
        device_is_trusted = False
        absolute_session_expiry = None
        if device_id:
            _ensure_revocation_store_ready()
            owns_state_session = database_session is None
            state_session = database_session or _RevocationSession()
            try:
                device_row = state_session.execute(
                    text(
                        "SELECT trusted, trusted_expires_at, revoked_at FROM user_devices "
                        "WHERE tenant_id = :tenant_id AND user_id = :user_id AND device_id = :device_id"
                    ),
                    {"tenant_id": tenant_id, "user_id": user_id, "device_id": device_id},
                ).first()
                if device_row and device_row[0] and device_row[1] is not None and device_row[2] is None:
                    trusted_expiry = device_row[1]
                    trusted_expiry = trusted_expiry.replace(tzinfo=UTC) if trusted_expiry.tzinfo is None else trusted_expiry
                    device_is_trusted = trusted_expiry > now
                if session_id:
                    session_row = state_session.execute(
                        text(
                            "SELECT absolute_expires_at, session_metadata FROM user_sessions "
                            "WHERE id = :session_id AND tenant_id = :tenant_id AND user_id = :user_id"
                        ),
                        {"session_id": session_id, "tenant_id": tenant_id, "user_id": user_id},
                    ).first()
                    if session_row:
                        absolute_session_expiry = _as_utc_datetime(session_row[0])
            finally:
                if owns_state_session:
                    state_session.close()
        policy = session_policy_for_roles(normalized_roles, trusted_device=device_is_trusted)
        expires_at = now + timedelta(seconds=policy["absolute_lifetime_seconds"])
        if absolute_session_expiry is not None:
            expires_at = min(expires_at, absolute_session_expiry)
        payload = {
            "type": "refresh",
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "auth_version": authorization_version,
            "user_id": user_id,
            "username": username,
            "tenant_id": tenant_id,
            "roles": normalized_roles,
            "permissions": permissions,
            "jti": token_jti,
            "family_id": token_family_id,
            "iat": now,
            "exp": expires_at,
        }
        if email_verified is not None:
            payload["email_verified"] = bool(email_verified)
        if onboarding_completed is not None:
            payload["onboarding_completed"] = bool(onboarding_completed)
        if organization_id:
            payload["organization_id"] = str(organization_id)
        if session_id:
            payload["session_id"] = str(session_id)
        if device_id:
            payload["device_id"] = str(device_id)
        token = jwt.encode(payload, _jwt_signing_key(), algorithm=ALGORITHM, headers={"kid": JWT_ACTIVE_KID})
        _ensure_revocation_store_ready()
        owns_database_session = database_session is None
        session = database_session or _RevocationSession()
        try:
            session.add(RefreshTokenRecord(
                jti=token_jti,
                token_hash=cls._hash_refresh_token(token),
                family_id=token_family_id,
                user_id=user_id,
                username=username,
                tenant_id=tenant_id,
                session_id=str(session_id) if session_id else None,
                device_id=str(device_id) if device_id else None,
                user_agent=user_agent,
                ip_address=ip_address,
                issued_at=now,
                expires_at=expires_at,
            ))
            if owns_database_session:
                session.commit()
        except Exception:
            if owns_database_session:
                session.rollback()
            logger.exception("Failed to persist refresh token state for JTI %s", token_jti)
            raise
        finally:
            if owns_database_session:
                session.close()
        return token

    @staticmethod
    def _hash_refresh_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @classmethod
    def verify_token(cls, token: str) -> User | None:
        """Verify JWT signature, expiry, and revocation state to return a User principal."""
        try:
            payload = jwt.decode(
                token,
                _jwt_verification_key(token),
                algorithms=[ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
                leeway=JWT_LEEWAY_SECONDS,
                options={"require": _JWT_REQUIRED_CLAIMS},
            )
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return None

        if payload.get("type", "access") != "access":
            return None

        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti.strip():
            return None
        if cls.is_token_revoked(jti):
            logger.warning("Attempted authentication with revoked JTI: %s", jti)
            return None

        try:
            user_id = payload.get("sub") or payload["user_id"]
            username = payload.get("username") or payload.get("sub") or "unknown-user"
            tenant_id = payload["tenant_id"]
        except KeyError as exc:
            logger.warning("JWT payload missing mandatory claim: %s", exc)
            return None

        if not isinstance(user_id, str) or not user_id.strip():
            logger.warning("JWT payload has invalid user_id claim")
            return None
        if not isinstance(username, str) or not username.strip():
            logger.warning("JWT payload has invalid username claim")
            return None
        if not _valid_tenant_id(tenant_id):
            logger.warning("JWT payload has invalid tenant_id claim")
            return None
        principal_type = payload.get("principal_type")
        if principal_type is not None:
            principal_id = payload.get("principal_id")
            if principal_id != user_id:
                return None
            return cls._verify_machine_principal(
                principal_type,
                principal_id,
                tenant_id,
                payload.get("auth_version"),
                payload.get("permissions"),
            )
        if not _session_is_active(
            payload.get("session_id"),
            user_id,
            tenant_id,
            payload.get("organization_id"),
        ):
            logger.warning("JWT payload references an inactive or unknown session")
            return None
        account_context = _account_authorization_context(
            user_id,
            tenant_id,
            payload.get("auth_version"),
            payload.get("organization_id"),
        )
        if account_context is None:
            logger.warning("JWT payload references a disabled or stale account")
            return None

        roles = payload.get("roles")
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            logger.warning("JWT payload has invalid roles claim")
            return None

        normalized_roles: list[str] = []
        for role in roles:
            normalized = cls.normalize_role_name(role)
            if normalized not in cls.ROLE_PERMISSIONS:
                logger.warning("JWT payload contains unknown role")
                return None
            if normalized not in normalized_roles:
                normalized_roles.append(normalized)

        if not normalized_roles:
            logger.warning("JWT payload contains no valid roles")
            return None

        permissions_claim = payload.get("permissions")
        if permissions_claim is not None and (not isinstance(permissions_claim, list) or not all(isinstance(permission, str) for permission in permissions_claim)):
            logger.warning("JWT payload has invalid permissions claim")
            return None

        token_role_permissions = cls._get_permissions_for_roles(normalized_roles)
        if permissions_claim is not None and any(permission not in token_role_permissions for permission in permissions_claim):
            logger.warning("JWT payload contains permissions not consistent with confirmed roles for user %s", user_id)
            return None

        if "super-admin" not in normalized_roles:
            if account_context.get("_organization_membership_valid") is True:
                organization_role = account_context.get("organization_role")
                normalized_organization_role = cls.normalize_role_name(organization_role)
                normalized_roles = [normalized_organization_role] if normalized_organization_role else []
            elif account_context.get("_organization_membership_valid") is False:
                normalized_roles = []

        trusted_permissions = cls._get_permissions_for_roles(normalized_roles)
        current_organization_id = (
            account_context.get("organization_id")
            if "organization_id" in account_context
            else payload.get("organization_id")
        )
        if not isinstance(current_organization_id, str) or not current_organization_id.strip():
            current_organization_id = None
        email_verified = account_context.get("email_verified")
        if not isinstance(email_verified, bool):
            email_verified = payload.get("email_verified")
        onboarding_completed = account_context.get("onboarding_completed")
        if not isinstance(onboarding_completed, bool):
            onboarding_completed = payload.get("onboarding_completed")

        principal = User(
            user_id=user_id,
            username=username,
            tenant_id=tenant_id,
            roles=normalized_roles,
            permissions=trusted_permissions,
            organization_id=current_organization_id,
            organization_id_explicit=isinstance(payload.get("organization_id"), str)
            and bool(payload.get("organization_id", "").strip()),
            session_id=payload.get("session_id"),
            email_verified=email_verified,
            onboarding_completed=onboarding_completed,
        )
        if tenant_id == FIRST_PLATFORM_OPERATOR_TENANT and "super-admin" in normalized_roles:
            if not cls.has_verified_mfa_session(principal):
                return None
        principal.permissions = sorted(
            set(principal.permissions).union(cls._assigned_role_permissions(principal))
        )
        return principal

    @classmethod
    def generate_mfa_enrollment_token(
        cls, user_id: str, username: str, tenant_id: str, authorization_version: int,
    ) -> str:
        """Mint a short-lived credential that can only start/finish MFA enrollment."""
        now = datetime.now(UTC)
        payload = {
            "type": "mfa_enrollment",
            "iss": JWT_ISSUER,
            "aud": f"{JWT_AUDIENCE}:mfa-enrollment",
            "sub": user_id,
            "user_id": user_id,
            "username": username,
            "tenant_id": tenant_id,
            "auth_version": int(authorization_version),
            "jti": str(uuid.uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=10),
        }
        return jwt.encode(payload, _jwt_signing_key(), algorithm=ALGORITHM, headers={"kid": JWT_ACTIVE_KID})

    @classmethod
    def verify_mfa_enrollment_token(cls, token: str) -> User | None:
        """Validate enrollment-only credentials against current account state."""
        try:
            payload = jwt.decode(
                token,
                _jwt_verification_key(token),
                algorithms=[ALGORITHM],
                issuer=JWT_ISSUER,
                audience=f"{JWT_AUDIENCE}:mfa-enrollment",
                leeway=JWT_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "user_id", "tenant_id", "username", "auth_version", "jti"]},
            )
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return None
        user_id = payload.get("user_id")
        tenant_id = payload.get("tenant_id")
        username = payload.get("username")
        jti = payload.get("jti")
        if (
            payload.get("type") != "mfa_enrollment"
            or not isinstance(user_id, str) or not user_id.strip()
            or payload.get("sub") != user_id
            or not isinstance(username, str) or not username.strip()
            or not _valid_tenant_id(tenant_id)
            or not isinstance(jti, str) or not jti.strip()
        ):
            return None
        try:
            from pesaguard_backend_pipeline.models import UserAccount
            _ensure_revocation_store_ready()
            session = _RevocationSession()
            try:
                account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
                attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
                if (
                    account is None or account.status != "active" or attributes.get("email_verified") is not True or account.mfa_enabled
                    or int(account.authorization_version or 0) != int(payload["auth_version"])
                ):
                    return None
            finally:
                session.close()
        except Exception as exc:
            raise AuthenticationUnavailable("MFA enrollment state is unavailable") from exc
        return User(
            user_id=user_id,
            username=username,
            tenant_id=tenant_id,
            roles=[],
            permissions=[],
            principal_type="mfa_enrollment",
            email_verified=True,
            onboarding_completed=False,
        )

    @classmethod
    def verify_refresh_token(cls, token: str) -> User | None:
        """Verify a refresh JWT and require an active persisted token record."""
        try:
            payload = jwt.decode(
                token,
                _jwt_verification_key(token),
                algorithms=[ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
                leeway=JWT_LEEWAY_SECONDS,
                options={"require": _REFRESH_TOKEN_REQUIRED_CLAIMS},
            )
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return None

        if payload.get("type", "access") != "refresh":
            return None

        jti = payload.get("jti")
        family_id = payload.get("family_id")
        if not isinstance(jti, str) or not jti.strip() or not isinstance(family_id, str):
            return None
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            record = session.get(RefreshTokenRecord, jti)
            if (
                record is None
                or record.token_hash != cls._hash_refresh_token(token)
                or record.family_id != family_id
                or record.used_at is not None
                or record.revoked_at is not None
                or record.family_revoked
            ):
                return None
        finally:
            session.close()

        if cls.is_token_revoked(jti):
            logger.warning("Attempted authentication with revoked JTI: %s", jti)
            return None

        try:
            user_id = payload["user_id"]
            username = payload["username"]
            tenant_id = payload["tenant_id"]
        except KeyError as exc:
            logger.warning("JWT payload missing mandatory claim: %s", exc)
            return None

        if not isinstance(user_id, str) or not user_id.strip():
            logger.warning("JWT payload has invalid user_id claim")
            return None
        if not isinstance(username, str) or not username.strip():
            logger.warning("JWT payload has invalid username claim")
            return None
        if not _valid_tenant_id(tenant_id):
            logger.warning("JWT payload has invalid tenant_id claim")
            return None
        if not _session_is_active(
            payload.get("session_id"),
            user_id,
            tenant_id,
            payload.get("organization_id"),
        ):
            logger.warning("JWT payload references an inactive or unknown session")
            return None
        if not _account_is_active_and_current(user_id, tenant_id, payload.get("auth_version")):
            logger.warning("JWT payload references a disabled or stale account")
            return None

        roles = payload.get("roles")
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            logger.warning("JWT payload has invalid roles claim")
            return None

        normalized_roles: list[str] = []
        for role in roles:
            normalized = cls.normalize_role_name(role)
            if normalized not in cls.ROLE_PERMISSIONS:
                logger.warning("JWT payload contains unknown role")
                return None
            if normalized not in normalized_roles:
                normalized_roles.append(normalized)

        if not normalized_roles:
            logger.warning("JWT payload contains no valid roles")
            return None

        permissions_claim = payload.get("permissions")
        if permissions_claim is not None and (not isinstance(permissions_claim, list) or not all(isinstance(permission, str) for permission in permissions_claim)):
            logger.warning("JWT payload has invalid permissions claim")
            return None

        trusted_permissions = cls._get_permissions_for_roles(normalized_roles)
        if permissions_claim is not None and any(permission not in trusted_permissions for permission in permissions_claim):
            logger.warning("JWT payload contains permissions not consistent with confirmed roles for user %s", user_id)
            return None

        return User(
            user_id=user_id,
            username=username,
            tenant_id=tenant_id,
            roles=normalized_roles,
            permissions=trusted_permissions,
            organization_id=payload.get("organization_id"),
            session_id=payload.get("session_id"),
        )

    @classmethod
    def rotate_refresh_token(
        cls,
        token: str,
        device_id: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[User, str] | None:
        """Atomically consume a refresh token and issue its replacement.

        A short same-device grace period lets concurrent browser tabs retry with
        the replacement cookie instead of treating a legitimate rotation race as
        token theft.
        """
        user = cls.verify_refresh_token(token)
        if user is None:
            try:
                payload = jwt.decode(
                    token,
                    _jwt_verification_key(token),
                    algorithms=[ALGORITHM],
                    issuer=JWT_ISSUER,
                    audience=JWT_AUDIENCE,
                    leeway=JWT_LEEWAY_SECONDS,
                    options={"verify_exp": False, "require": _REFRESH_TOKEN_REQUIRED_CLAIMS},
                )
                family_id = payload.get("family_id")
                token_device_id = payload.get("device_id")
                if device_id is None and isinstance(token_device_id, str):
                    device_id = token_device_id
            except jwt.InvalidTokenError:
                return None
            if isinstance(family_id, str):
                jti = payload.get("jti")
                if isinstance(jti, str):
                    _ensure_revocation_store_ready()
                    session = _RevocationSession()
                    try:
                        record = session.get(RefreshTokenRecord, jti)
                        if (
                            record is not None
                            and record.token_hash == cls._hash_refresh_token(token)
                            and record.family_id == family_id
                            and _refresh_rotation_grace_is_valid(
                                record,
                                payload,
                                device_id=device_id,
                                user_agent=user_agent,
                                ip_address=ip_address,
                            )
                            and _session_is_active(
                                payload.get("session_id"),
                                record.user_id,
                                record.tenant_id,
                                payload.get("organization_id"),
                            )
                            and _account_is_active_and_current(
                                record.user_id,
                                record.tenant_id,
                                payload.get("auth_version"),
                            )
                        ):
                            raise RefreshTokenRotationInProgress()
                    finally:
                        session.close()
                cls._revoke_refresh_family(family_id, "refresh token reuse detected")
            return None

        try:
            payload = jwt.decode(
                token,
                _jwt_verification_key(token),
                algorithms=[ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
                leeway=JWT_LEEWAY_SECONDS,
                options={"require": _REFRESH_TOKEN_REQUIRED_CLAIMS},
            )
        except jwt.InvalidTokenError:
            return None
        token_device_id = payload.get("device_id")
        if device_id is None and isinstance(token_device_id, str):
            device_id = token_device_id
        family_id = payload["family_id"]
        jti = payload["jti"]
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        now = datetime.now(UTC)
        try:
            record = session.query(RefreshTokenRecord).filter_by(jti=jti).with_for_update().one_or_none()
            if record is None:
                session.rollback()
                cls._revoke_refresh_family(family_id, "refresh token reuse detected")
                return None
            if record.used_at is not None or record.revoked_at is not None or record.family_revoked:
                grace_is_valid = (
                    record.token_hash == cls._hash_refresh_token(token)
                    and record.family_id == family_id
                    and _refresh_rotation_grace_is_valid(
                        record,
                        payload,
                        device_id=device_id,
                        user_agent=user_agent,
                        ip_address=ip_address,
                    )
                    and _session_is_active(
                        payload.get("session_id"),
                        record.user_id,
                        record.tenant_id,
                        payload.get("organization_id"),
                    )
                    and _account_is_active_and_current(
                        record.user_id,
                        record.tenant_id,
                        payload.get("auth_version"),
                    )
                )
                session.rollback()
                if grace_is_valid:
                    raise RefreshTokenRotationInProgress()
                cls._revoke_refresh_family(family_id, "refresh token reuse detected")
                return None
            if record.device_id and record.device_id != device_id:
                session.rollback()
                cls._revoke_refresh_family(family_id, "refresh token device mismatch")
                return None
            record.used_at = now
            record.revoked_at = now
            session.commit()
        finally:
            session.close()

        replacement = cls.generate_refresh_token(
            user_id=user.user_id,
            username=user.username,
            tenant_id=user.tenant_id,
            roles=user.roles,
            session_id=payload.get("session_id"),
            organization_id=payload.get("organization_id"),
            family_id=family_id,
            device_id=device_id or record.device_id,
            user_agent=user_agent or record.user_agent,
            ip_address=ip_address or record.ip_address,
            email_verified=payload.get("email_verified"),
            onboarding_completed=payload.get("onboarding_completed"),
        )
        return user, replacement

    @classmethod
    def _revoke_refresh_family(cls, family_id: str, reason: str) -> None:
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            now = datetime.now(UTC)
            session.query(RefreshTokenRecord).filter(
                RefreshTokenRecord.family_id == family_id,
                RefreshTokenRecord.family_revoked.is_(False),
            ).update({
                RefreshTokenRecord.family_revoked: True,
                RefreshTokenRecord.revoked_at: now,
            }, synchronize_session=False)
            session.commit()
            logger.warning("Revoked refresh-token family %s: %s", family_id, reason)
        except Exception:
            session.rollback()
            logger.exception("Failed to revoke refresh-token family %s", family_id)
            raise AuthenticationUnavailable("Refresh-token revocation is unavailable")
        finally:
            session.close()

    @classmethod
    def revoke_session_tokens(cls, session_id: str, reason: str = "session revoked") -> None:
        """Revoke all refresh tokens bound to a server-side session."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string.")
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            now = datetime.now(UTC)
            session.query(RefreshTokenRecord).filter(
                RefreshTokenRecord.session_id == session_id,
                RefreshTokenRecord.revoked_at.is_(None),
            ).update({"revoked_at": now}, synchronize_session=False)
            session.commit()
        except Exception as exc:
            session.rollback()
            logger.exception("Failed to revoke refresh tokens for session %s", session_id)
            raise AuthenticationUnavailable("Session revocation is unavailable") from exc
        finally:
            session.close()

    @classmethod
    def _get_permissions_for_roles(cls, roles: list[str]) -> list[str]:
        """Compute the unique set of permission strings for a given list of roles."""
        permissions = set()
        unknown_roles = []
        for role in roles:
            normalized = cls.normalize_role_name(role) if isinstance(role, str) else None
            if normalized in cls.ROLE_PERMISSIONS:
                permissions.update(cls.ROLE_PERMISSIONS[normalized])
            else:
                unknown_roles.append(role)

        if unknown_roles:
            logger.warning("Unrecognized roles requested during token generation: %s", unknown_roles)
        return sorted(permissions)

    @classmethod
    def is_token_revoked(cls, jti: str) -> bool:
        """Check if a token's JTI exists in the database revocation store."""
        if not isinstance(jti, str) or not jti.strip():
            return True
        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            return session.get(RevokedToken, jti) is not None
        except Exception as exc:
            session.rollback()
            logger.exception("Failed checking token revocation status for JTI %s", jti)
            raise AuthenticationUnavailable("Token revocation status is unavailable") from exc
        finally:
            session.close()

    @classmethod
    def revoke_token(cls, token: str, reason: str | None = None) -> None:
        """Extract a token's JTI and insert it into the distributed revocation table."""
        reason = _sanitize_revocation_reason(reason)
        try:
            payload = jwt.decode(
                token, _jwt_verification_key(token), algorithms=[ALGORITHM],
                options={"verify_exp": False},
            )
        except jwt.InvalidTokenError:
            logger.warning("revoke_token called with unparseable or invalid signature token.")
            return

        jti = payload.get("jti")
        if not jti:
            logger.warning("revoke_token called on token lacking a JTI claim.")
            return

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            existing = session.get(RevokedToken, jti)
            if not existing:
                session.add(RevokedToken(jti=jti, reason=reason, revoked_at=datetime.now(UTC)))
                session.commit()
                logger.info("Token JTI %s successfully revoked.", jti)
        except Exception as exc:
            logger.exception("Failed to persist token revocation for JTI %s", jti)
            session.rollback()
            raise AuthenticationUnavailable("Token revocation is unavailable") from exc
        finally:
            session.close()

    @classmethod
    def revoke_refresh_token(cls, token: str, reason: str = "refresh token revoked") -> None:
        """Revoke a specific refresh token or an entire refresh family if reuse is detected."""
        try:
            payload = jwt.decode(
                token,
                _jwt_verification_key(token),
                algorithms=[ALGORITHM],
                issuer=JWT_ISSUER,
                audience=JWT_AUDIENCE,
                leeway=JWT_LEEWAY_SECONDS,
                options={"verify_exp": False, "require": ["jti", "family_id"]},
            )
        except jwt.InvalidTokenError:
            return
        family_id = payload.get("family_id")
        if not isinstance(family_id, str):
            return
        cls._revoke_refresh_family(family_id, reason)

    @classmethod
    def revoke_api_key(cls, key_id: str, tenant_id: str, reason: str = "api key revoked") -> None:
        """Mark a tenant API key as no longer trusted."""
        from pesaguard_backend_pipeline.models import ApiKeyRecord

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            record = session.query(ApiKeyRecord).filter_by(id=key_id, tenant_id=tenant_id).first()
            if record is not None:
                record.active = False
                record.revoked_at = datetime.now(UTC)
                record.api_metadata = {**(record.api_metadata or {}), "revoked_reason": reason}
                session.commit()
        finally:
            session.close()

    @classmethod
    def revoke_service_credential(cls, credential_id: str, tenant_id: str, reason: str = "service credential revoked") -> None:
        """Mark a workload/service credential as revoked."""
        from pesaguard_backend_pipeline.models import ServiceCredentialRecord

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            record = session.query(ServiceCredentialRecord).filter_by(id=credential_id, tenant_id=tenant_id).first()
            if record is not None:
                record.status = "revoked"
                record.revoked_at = datetime.now(UTC)
                record.reason = reason
                record.revoked_by = "system"
                session.commit()
        finally:
            session.close()

    @classmethod
    def revoke_user_access(cls, user_id: str, tenant_id: str, reason: str = "user revocation") -> None:
        """Terminate all sessions, refresh tokens, and per-user credentials for a user."""
        from pesaguard_backend_pipeline.models import ApiKeyRecord, ServiceCredentialRecord, UserSession

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            now = datetime.now(UTC)
            for record in session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).all():
                record.active = False
                record.state = "REVOKED"
                record.revoked_at = now
                try:
                    cls.revoke_session_tokens(record.id, reason=reason)
                except AuthenticationUnavailable:
                    logger.warning("Unable to revoke refresh tokens for revoked session %s", record.id)
            session.query(ApiKeyRecord).filter(
                ApiKeyRecord.tenant_id == tenant_id,
                ApiKeyRecord.active.is_(True),
                ApiKeyRecord.api_metadata.isnot(None),
            ).all()
            for record in session.query(ApiKeyRecord).filter(
                ApiKeyRecord.tenant_id == tenant_id,
                ApiKeyRecord.active.is_(True),
            ).all():
                metadata = record.api_metadata or {}
                if isinstance(metadata, dict) and metadata.get("owner_user_id") == user_id:
                    record.active = False
                    record.revoked_at = now
            for record in session.query(ServiceCredentialRecord).filter(
                ServiceCredentialRecord.tenant_id == tenant_id,
                ServiceCredentialRecord.status == "active",
            ).all():
                metadata = record.credential_metadata or {}
                if isinstance(metadata, dict) and metadata.get("owner_user_id") == user_id:
                    record.status = "revoked"
                    record.revoked_at = now
                    record.reason = reason
                    record.revoked_by = "system"
            session.commit()
        finally:
            session.close()

    @classmethod
    def revoke_device_access(cls, device_id: str, tenant_id: str, reason: str = "device revocation") -> None:
        """End all sessions and refresh tokens associated with a specific device."""
        from pesaguard_backend_pipeline.models import UserSession

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            now = datetime.now(UTC)
            records = session.query(UserSession).filter_by(device_id=device_id, tenant_id=tenant_id, active=True).all()
            for record in records:
                record.active = False
                record.state = "REVOKED"
                record.revoked_at = now
                cls.revoke_session_tokens(record.id, reason=reason)
            session.commit()
        finally:
            session.close()

    @classmethod
    def revoke_session_access(cls, session_id: str, tenant_id: str | None = None, reason: str = "session revocation") -> None:
        """Close one specific user session and its refresh family."""
        from pesaguard_backend_pipeline.models import UserSession

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            query = session.query(UserSession).filter_by(id=session_id)
            if tenant_id is not None:
                query = query.filter_by(tenant_id=tenant_id)
            record = query.first()
            if record is not None:
                record.active = False
                record.state = "REVOKED"
                record.revoked_at = datetime.now(UTC)
                cls.revoke_session_tokens(record.id, reason=reason)
                session.commit()
        finally:
            session.close()

    @classmethod
    def emergency_global_revocation(cls, reason: str = "emergency global revocation") -> None:
        """Immediately disable all active sessions, refresh tokens, and trusted API credentials."""
        from pesaguard_backend_pipeline.models import ApiKeyRecord, ServiceCredentialRecord, UserSession

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            now = datetime.now(UTC)
            for record in session.query(UserSession).filter(UserSession.active.is_(True)).all():
                record.active = False
                record.state = "REVOKED"
                record.revoked_at = now
                cls.revoke_session_tokens(record.id, reason=reason)
            for record in session.query(ApiKeyRecord).filter(ApiKeyRecord.active.is_(True)).all():
                record.active = False
                record.revoked_at = now
            for record in session.query(ServiceCredentialRecord).filter(ServiceCredentialRecord.status == "active").all():
                record.status = "revoked"
                record.revoked_at = now
                record.reason = reason
            session.commit()
        finally:
            session.close()

    @classmethod
    def check_permission(cls, user: User, required_permission: str) -> bool:
        """Check token scopes and active database-backed role assignments."""
        if required_permission == "read:workspace_search":
            search_permissions = {
                "read:transactions",
                "read:discrepancies",
                "read:analytics",
                "read:reports",
                "read:settings",
                "write:investigation_notes",
            }
            granted = set(user.permissions or [])
            if getattr(user, "principal_type", "") not in {"api_key", "developer_api_key"}:
                granted.update(cls._assigned_role_permissions(user))
            return bool(search_permissions.intersection(granted))
        if required_permission in user.permissions:
            return True
        if getattr(user, "principal_type", "") in {"api_key", "developer_api_key"}:
            return False
        return required_permission in cls._assigned_role_permissions(user)

    @classmethod
    def has_verified_mfa_session(cls, user: User) -> bool:
        """Return whether this live user session has persisted MFA verification."""
        session_id = getattr(user, "session_id", None)
        if (
            getattr(user, "principal_type", "") != "user"
            or not isinstance(session_id, str)
            or not session_id.strip()
        ):
            return False

        try:
            from pesaguard_backend_pipeline.models import UserSession

            _ensure_revocation_store_ready()
            session = _RevocationSession()
            try:
                row = session.query(UserSession).filter_by(
                    id=session_id,
                    tenant_id=user.tenant_id,
                    user_id=user.user_id,
                    active=True,
                    state="ACTIVE",
                ).one_or_none()
                return bool(
                    row and row.mfa_verified and (
                        user.tenant_id != FIRST_PLATFORM_OPERATOR_TENANT
                        or row.authentication_method in _PLATFORM_OPERATOR_LOGIN_METHODS
                    )
                )
            finally:
                session.close()
        except AuthenticationUnavailable:
            raise
        except Exception as exc:
            raise AuthenticationUnavailable(
                "Administrator authentication state is unavailable"
            ) from exc

    @classmethod
    def check_resource_permission(cls, user: User, required_permission: str, resource_id: str) -> bool:
        """Check a permission granted for the exact resource or a broader active scope."""
        if cls.check_permission(user, required_permission):
            return True
        if not isinstance(resource_id, str) or not resource_id.strip():
            return False
        return required_permission in cls._assigned_role_permissions(user, resource_id=resource_id)

    @classmethod
    def _assigned_role_permissions(cls, user: User, resource_id: str | None = None) -> set[str]:
        """Resolve active tenant/organization/team/resource role bindings without trusting JWT role data."""
        if getattr(user, "principal_type", "") in {"api_key", "developer_api_key"}:
            return set()
        try:
            try:
                from pesaguard_backend_pipeline.models import (
                    IAMPermission,
                    IAMRole,
                    IAMRoleBinding,
                    IAMRolePermission,
                    OrganizationMembership,
                )
            except ImportError:
                from pesaguard_backend_pipeline.models import (
                    IAMPermission,
                    IAMRole,
                    IAMRoleBinding,
                    IAMRolePermission,
                    OrganizationMembership,
                )

            subject_type = getattr(user, "principal_type", "user")
            scope_filters = [
                and_(
                    IAMRoleBinding.scope_type == "tenant",
                    IAMRoleBinding.scope_id == user.tenant_id,
                )
            ]
            if subject_type == "user":
                _ensure_revocation_store_ready()
                membership_session = _RevocationSession()
                try:
                    membership_query = membership_session.query(OrganizationMembership).filter_by(
                        tenant_id=user.tenant_id,
                        user_id=user.user_id,
                        active=True,
                    )
                    active_organization_id = str(getattr(user, "organization_id", "") or "").strip()
                    membership = (
                        membership_query.filter_by(organization_id=active_organization_id).one_or_none()
                        if active_organization_id
                        else None
                    )
                    if membership is not None:
                        canonical_role = cls.normalize_role_name(membership.role)
                        if canonical_role:
                            scope_filters.append(and_(
                                IAMRoleBinding.scope_type == "organization",
                                IAMRoleBinding.scope_id == membership.organization_id,
                                IAMRole.name == f"builtin:{canonical_role}",
                            ))
                        if membership.team_id:
                            scope_filters.append(and_(
                                IAMRoleBinding.scope_type == "team",
                                IAMRoleBinding.scope_id == membership.team_id,
                            ))
                finally:
                    membership_session.close()
            if resource_id is not None:
                scope_filters.append(and_(
                    IAMRoleBinding.scope_type == "resource",
                    IAMRoleBinding.scope_id == resource_id,
                ))

            _ensure_revocation_store_ready()
            session = _RevocationSession()
            try:
                allowed_builtin_roles = [
                    f"builtin:{role}" for role in cls.ROLE_PERMISSIONS if role != "super-admin"
                ]
                rows = session.query(IAMRole.name, IAMPermission.name).join(
                    IAMRolePermission, IAMRolePermission.permission_id == IAMPermission.id
                ).join(
                    IAMRole, IAMRole.id == IAMRolePermission.role_id
                ).join(
                    IAMRoleBinding, IAMRoleBinding.role_id == IAMRole.id
                ).filter(
                    IAMRoleBinding.tenant_id == user.tenant_id,
                    IAMRoleBinding.subject_type == subject_type,
                    IAMRoleBinding.subject_id == user.user_id,
                    IAMRoleBinding.status == "active",
                    IAMRole.status == "active",
                    IAMRole.managed.is_(True),
                    IAMRole.name.in_(allowed_builtin_roles),
                    or_(*scope_filters),
                ).all()
                permissions = set()
                for role_name, name in rows:
                    canonical_role = role_name.removeprefix("builtin:")
                    if name not in cls.ROLE_PERMISSIONS.get(canonical_role, ()):
                        logger.warning("Ignoring permission outside canonical role definition")
                        continue
                    try:
                        permissions.add(cls.normalize_machine_scopes([name])[0])
                    except ValueError:
                        logger.warning("Ignoring malformed database role permission")
                return permissions
            finally:
                session.close()
        except AuthenticationUnavailable:
            raise
        except Exception as exc:
            logger.exception("Failed to resolve database-backed role permissions")
            raise AuthenticationUnavailable("Authorization state is unavailable") from exc

    @classmethod
    def check_tenant_access(cls, user: User, tenant_id: str) -> bool:
        """Verify that a user is scoped to access the specified tenant_id."""
        if getattr(user, "principal_type", "") == "dev_user":
            return _valid_tenant_id(tenant_id) and user.tenant_id == tenant_id
        return _valid_tenant_id(tenant_id) and (
            user.tenant_id == tenant_id or cls.check_permission(user, "manage:all_tenants")
        )

    @classmethod
    def verify_api_key(cls, api_key: str) -> User | None:
        """Verify a tenant-scoped API key and return a constrained principal."""
        if not isinstance(api_key, str) or not api_key.startswith(("pk_", "pgk_")):
            return None

        _ensure_revocation_store_ready()
        try:
            from pesaguard_backend_pipeline.models import ApiKeyRecord, Organization
        except ImportError:
            from pesaguard_backend_pipeline.models import ApiKeyRecord, Organization

        key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        session = _RevocationSession()
        try:
            record = session.query(ApiKeyRecord).filter(
                ApiKeyRecord.key_hash == key_hash,
                ApiKeyRecord.active.is_(True),
                ApiKeyRecord.revoked_at.is_(None),
            ).first()
            now = datetime.now(UTC)
            if record is None or (record.expires_at is not None and record.expires_at <= now):
                return None

            scopes = record.scopes or []
            if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
                return None
            try:
                normalized_scopes = cls.normalize_machine_scopes(scopes)
            except (TypeError, ValueError):
                logger.warning("API key %s contains invalid scopes", record.id)
                return None
            metadata = record.api_metadata or {}
            if not isinstance(metadata, dict):
                return None
            organization_id = metadata.get("organization_id")
            is_developer_key = metadata.get("source") == "developer-platform"
            ip_allowlist = []
            if is_developer_key:
                # The signed bridge provisions an external project/environment
                # partition. Its organization UUID is shared across partitions.
                try:
                    scoped_tenant = developer_scope_tenant_id(
                        organization_id, metadata.get("project_id"), metadata.get("environment_id"),
                    )
                except ValueError:
                    return None
                if record.tenant_id != scoped_tenant or metadata.get("source_status") != "ACTIVE":
                    return None
                ip_allowlist = metadata.get("ip_allowlist", [])
                if not isinstance(ip_allowlist, list) or not all(
                    isinstance(network, str) for network in ip_allowlist
                ):
                    return None
            elif organization_id is not None:
                if not isinstance(organization_id, str) or not organization_id.strip():
                    return None
                organization_id = organization_id.strip()
                organization = session.query(Organization.id).filter_by(
                    id=organization_id,
                    tenant_id=record.tenant_id,
                    status="active",
                ).one_or_none()
                if organization is None:
                    return None
            # The role column is retained for compatibility and display only.
            # Every API key is authorized solely by validated persisted scopes.
            record.last_used_at = now
            session.commit()
            return User(
                user_id=record.id,
                username=f"api-key:{record.key_prefix}",
                tenant_id=record.tenant_id,
                roles=[],
                permissions=normalized_scopes,
                organization_id=organization_id,
                organization_id_explicit=bool(organization_id),
                principal_type="developer_api_key" if is_developer_key else "api_key",
                api_key_ip_allowlist=ip_allowlist,
            )
        except Exception as exc:
            session.rollback()
            logger.exception("Failed to verify API key")
            raise AuthenticationUnavailable("API-key authentication is unavailable") from exc
        finally:
            session.close()


def _organization_verification_is_pending(user: User) -> bool:
    _ensure_revocation_store_ready()
    try:
        from pesaguard_backend_pipeline.models import Organization, UserAccount
    except ImportError:
        from pesaguard_backend_pipeline.models import Organization, UserAccount

    session = _RevocationSession()
    try:
        account = session.query(UserAccount.attributes).filter_by(
            id=user.user_id,
            tenant_id=user.tenant_id,
        ).first()
        if account is None:
            raise AuthenticationUnavailable("Account authorization state is unavailable")
        account_attributes = account[0]
        attributes = account_attributes if isinstance(account_attributes, dict) else {}
        organization_id = (
            attributes.get("organization_id")
            if "organization_id" in attributes
            else user.organization_id
        )
        if not isinstance(organization_id, str) or not organization_id.strip():
            return False
        if user.organization_id and organization_id != user.organization_id:
            return True

        verification = attributes.get("organization_verification")
        if isinstance(verification, dict) and "status" in verification:
            return str(verification.get("status") or "").strip().lower() not in {
                "verified",
                "not_required",
            }

        organization = session.query(Organization.status).filter_by(
            id=organization_id,
            tenant_id=user.tenant_id,
        ).first()
        return organization is None or organization.status != "active"
    except AuthenticationUnavailable:
        raise
    except Exception as exc:
        session.rollback()
        raise AuthenticationUnavailable("Organization authorization state is unavailable") from exc
    finally:
        session.close()


def _organization_lifecycle_restricts_access(user: User) -> bool:
    try:
        try:
            from pesaguard_backend_pipeline.models import Organization, UserAccount
        except ImportError:
            from pesaguard_backend_pipeline.models import Organization, UserAccount

        _ensure_revocation_store_ready()
        session = _RevocationSession()
        try:
            token_organization_id = getattr(user, "organization_id", None)
            organization_id = token_organization_id
            principal_type = getattr(user, "principal_type", "user")
            if principal_type == "user":
                account = session.query(UserAccount.attributes).filter_by(
                    id=user.user_id,
                    tenant_id=user.tenant_id,
                ).first()
                if account is None:
                    raise AuthenticationUnavailable("Account authorization state is unavailable")
                account_attributes = account[0] if isinstance(account[0], dict) else {}
                account_organization_id = account_attributes.get("organization_id")
                if (
                    isinstance(token_organization_id, str)
                    and token_organization_id
                    and isinstance(account_organization_id, str)
                    and account_organization_id
                    and token_organization_id != account_organization_id
                ):
                    return True
                if not isinstance(organization_id, str) or not organization_id:
                    organization_id = account_organization_id
            if not isinstance(organization_id, str) or not organization_id:
                return False
            status = session.query(Organization.status).filter_by(
                id=organization_id,
                tenant_id=user.tenant_id,
            ).scalar()
            if status is None and principal_type == "developer_api_key":
                return False
            return str(status or "").strip().lower() != "active"
        finally:
            session.close()
    except AuthenticationUnavailable:
        raise
    except SQLAlchemyError as exc:
        raise AuthenticationUnavailable("Organization lifecycle state is unavailable") from exc


def _workspace_approval_code(organization: Any, submission: Any, user_id: str) -> str | None:
    """Resolve current approval evidence; a legacy marker cannot override a modern application."""
    if organization is None or organization.status != "active":
        return None
    is_owner = organization.owner_user_id == user_id
    if submission is not None:
        if (
            submission.application_status != "ACTIVE"
            or submission.provisioning_status != "ACTIVE"
            or submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}
        ):
            return None
        return "ACTIVE" if is_owner else "ACTIVE_MEMBERSHIP"

    settings = organization.settings if isinstance(organization.settings, dict) else {}
    activation = settings.get("activation")
    activation = activation if isinstance(activation, dict) else {}
    activated_by = activation.get("activated_by_user_id")
    if (
        str(activation.get("status") or "").upper() == "ACTIVE"
        and isinstance(activated_by, str)
        and activated_by.strip()
    ):
        return "ACTIVE_LEGACY_APPROVAL" if is_owner else "ACTIVE_MEMBERSHIP"
    return None


def _organization_workspace_access_allowed(user: User) -> bool:
    """Require an active organization and completed provisioning for workspace APIs."""
    if getattr(user, "principal_type", "user") == "user" and AuthRBAC.check_permission(user, "manage:all_tenants"):
        return True
    _ensure_revocation_store_ready()
    try:
        from pesaguard_backend_pipeline.models import (
            OnboardingSubmission,
            Organization,
            OrganizationMembership,
            UserAccount,
        )
    except ImportError:
        from pesaguard_backend_pipeline.models import (
            OnboardingSubmission,
            Organization,
            OrganizationMembership,
            UserAccount,
        )

    session = _RevocationSession()
    try:
        principal_type = getattr(user, "principal_type", "user")
        if principal_type == "user":
            account = session.query(UserAccount).filter_by(
                id=user.user_id,
                tenant_id=user.tenant_id,
            ).first()
            if account is None:
                raise AuthenticationUnavailable("Account authorization state is unavailable")
            attributes = account.attributes if isinstance(account.attributes, dict) else {}
            if (
                attributes.get("email_verified") is not True
                or attributes.get("onboarding_completed") is not True
            ):
                return False
            account_organization_id = attributes.get("organization_id")
            token_organization_id = getattr(user, "organization_id", None)
            if (
                token_organization_id
                and account_organization_id
                and token_organization_id != account_organization_id
            ):
                return False
            organization_id = token_organization_id or account_organization_id
        elif principal_type in {"api_key", "developer_api_key", "service"}:
            organization_id = getattr(user, "organization_id", None)
            if not isinstance(organization_id, str) or not organization_id.strip():
                if principal_type in {"api_key", "developer_api_key"}:
                    return False
                if not isinstance(user.tenant_id, str) or not user.tenant_id.strip():
                    return False
                return True
        else:
            return False
        if not isinstance(organization_id, str) or not organization_id.strip():
            return False
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=user.tenant_id,
        ).first()
        if organization is None:
            return principal_type == "developer_api_key"
        if organization.status != "active":
            return False
        if principal_type == "user":
            membership = session.query(OrganizationMembership.id).filter_by(
                tenant_id=user.tenant_id,
                organization_id=organization_id,
                user_id=user.user_id,
                active=True,
            ).first()
            if membership is None:
                return False

        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=user.tenant_id,
            organization_id=organization_id,
        ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()
        if principal_type == "user":
            return _workspace_approval_code(organization, submission, user.user_id) is not None
        if submission is not None and (
            submission.application_status != "ACTIVE"
            or submission.provisioning_status != "ACTIVE"
        ):
            return False
        return True
    except AuthenticationUnavailable:
        raise
    except SQLAlchemyError as exc:
        session.rollback()
        raise AuthenticationUnavailable("Organization membership state is unavailable") from exc
    finally:
        session.close()


def _application_portal_access_allowed(path: str, method: str = "GET", user: Any | None = None) -> bool:
    """Allow only application, support, and personal-security APIs before activation."""
    normalized_path = path.rstrip("/") or "/"
    for prefix in ("/api/v1/auth", "/api/auth"):
        if normalized_path == prefix or normalized_path.startswith(prefix + "/"):
            normalized_path = "/auth" + normalized_path[len(prefix):]
            break
    method = method.upper()
    if (
        normalized_path == "/auth/security/global-revoke"
        and method == "POST"
        and user is not None
        and AuthRBAC.check_permission(user, "manage:settings")
    ):
        return True

    if normalized_path == "/api/v1/support-cases" or normalized_path.startswith("/api/v1/support-cases/"):
        return True

    exact_methods = {
        "/auth/onboarding": {"GET"},
        "/auth/onboarding/access-resolution": {"GET"},
        "/auth/onboarding/mpesa-status": {"GET"},
        # Keep the established correction and resubmission API available to
        # applicants. The handlers still bind every operation to the
        # authenticated account's organization and enforce valid state.
        "/auth/onboarding/progress": {"POST"},
        "/auth/onboarding/complete": {"POST"},
        "/auth/onboarding/submissions": {"POST"},
        "/auth/onboarding/memberships": {"GET"},
        "/auth/onboarding/memberships/select": {"POST"},
        "/auth/onboarding/verification-documents": {"GET", "POST"},
        "/auth/onboarding/verification": {"GET"},
        "/auth/onboarding/verification/submit": {"POST"},
        "/auth/onboarding/notifications": {"GET"},
        "/auth/onboarding/notifications/unread-count": {"GET"},
        "/auth/onboarding/notifications/read-all": {"POST"},
        "/auth/logout": {"POST"},
        "/auth/logout-all": {"POST"},
        "/auth/revoke/refresh": {"POST"},
        "/auth/revoke/user": {"POST"},
        "/auth/verify": {"GET"},
        "/auth/revoke/device": {"POST"},
        "/auth/password/change": {"POST"},
        "/api/v1/mpesa/configuration": {"GET"},
        "/api/v1/integrations/mpesa/status": {"GET"},
        "/auth/account/email/change/request": {"POST"},
        "/auth/account/email/change/verify": {"POST"},
        "/auth/account/profile": {"GET", "PATCH"},
        "/auth/account/preferences": {"GET", "PATCH"},
        "/auth/account/activity": {"GET"},
        "/auth/account/lifecycle-requests": {"GET", "POST"},
        "/auth/google/link": {"POST"},
        "/auth/sessions": {"GET"},
        "/auth/revoke/device": {"POST"},
        "/auth/devices": {"GET"},
        "/auth/mfa/factors": {"GET"},
        "/auth/mfa/enroll": {"POST"},
        "/auth/mfa/enroll/verify": {"POST"},
        "/auth/mfa/recovery-codes/regenerate": {"POST"},
        "/auth/mfa/email/request": {"POST"},
        "/auth/mfa/email/verify": {"POST"},
        "/auth/mfa/challenge": {"POST"},
        "/auth/mfa/verify": {"POST"},
        "/auth/mfa/reset/request": {"POST"},
        "/auth/mfa/reset/confirm": {"POST"},
        "/auth/mfa/webauthn/enroll/options": {"POST"},
        "/auth/mfa/webauthn/enroll/verify": {"POST"},
        "/auth/mfa/webauthn/login/verify": {"POST"},
        "/auth/mfa/webauthn/step-up/options": {"POST"},
        "/auth/mfa/webauthn/step-up/verify": {"POST"},
        "/api/v1/mpesa/configuration": {"GET"},
        "/api/v1/integrations/mpesa/status": {"GET"},
    }
    if method in exact_methods.get(normalized_path, set()):
        return True

    patterns = (
        (r"/auth/onboarding/submission/[^/]+", {"GET"}),
        (r"/auth/onboarding/review/[^/]+", {"GET"}),
        (r"/auth/onboarding/information-requests/[^/]+/response", {"POST"}),
        (r"/auth/onboarding/verification-documents/[^/]+", {"DELETE"}),
        (r"/auth/onboarding/verification-documents/[^/]+/download", {"GET"}),
        (r"/auth/onboarding/applications/[^/]+/verification", {"GET"}),
        (r"/auth/onboarding/applications/[^/]+/verification/submit", {"POST"}),
        (r"/auth/onboarding/applications/[^/]+/reapply", {"POST"}),
        (r"/auth/onboarding/applications/[^/]+/appeal", {"GET", "POST"}),
        (r"/auth/onboarding/applications/[^/]+/withdraw", {"POST"}),
        (r"/auth/onboarding/notifications/[^/]+/read", {"POST"}),
        (r"/auth/sessions/[^/]+/(?:revoke|renew)", {"POST"}),
        (r"/auth/account/lifecycle-requests/[^/]+/cancel", {"POST"}),
        (r"/auth/devices/[^/]+/push-token", {"POST", "DELETE"}),
        (r"/auth/devices/[^/]+/(?:rename|revoke|trust|logout)", {"POST"}),
        (r"/auth/mfa/factors/[^/]+/revoke", {"POST"}),
    )
    if any(method in methods and re.fullmatch(pattern, normalized_path) for pattern, methods in patterns):
        return True

    return False


def _pre_onboarding_access_allowed(path: str, method: str = "GET") -> bool:
    """Allow onboarding setup endpoints without opening unrelated /auth APIs."""
    normalized_path = path.rstrip("/") or "/"
    for prefix in ("/api/v1/auth", "/api/auth"):
        if normalized_path == prefix or normalized_path.startswith(prefix + "/"):
            normalized_path = "/auth" + normalized_path[len(prefix):]
            break
    method = method.upper()
    exact_methods = {
        "/auth/onboarding": {"GET"},
        "/auth/onboarding/progress": {"POST"},
        "/auth/onboarding/complete": {"POST"},
        "/auth/onboarding/submissions": {"POST"},
        "/auth/onboarding/kra-pin/verify": {"POST"},
        "/auth/onboarding/review": {"GET"},
        "/auth/onboarding/verification": {"GET", "POST"},
        "/auth/onboarding/verification/submit": {"POST"},
        "/auth/onboarding/verification-documents": {"GET", "POST"},
        "/auth/onboarding/assisted-case": {"GET"},
        "/auth/invitations/accept": {"POST"},
        "/auth/onboarding/representative-document-assistance": {"POST"},
        "/auth/logout": {"POST"},
        "/auth/logout-all": {"POST"},
        "/auth/revoke/refresh": {"POST"},
        "/auth/revoke/user": {"POST"},
        "/auth/verify": {"GET"},
        "/auth/sessions": {"GET"},
        "/auth/devices": {"GET"},
        "/auth/password/change": {"POST"},
        "/api/v1/mpesa/configuration": {"GET", "PUT"},
        "/api/v1/mpesa/configuration/test": {"POST"},
        "/api/v1/integrations/mpesa/status": {"GET"},
        "/api/v1/integrations/mpesa/connect": {"POST"},
        "/api/v1/integrations/mpesa/detect": {"POST"},
    }
    if method in exact_methods.get(normalized_path, set()):
        return True
    patterns = (
        (r"/auth/onboarding/review/[^/]+", {"GET"}),
        (r"/auth/onboarding/representative-draft/[^/]+", {"GET"}),
        (r"/auth/onboarding/verification-documents/[^/]+/download", {"GET"}),
        (r"/auth/sessions/[^/]+/(?:revoke|renew)", {"POST"}),
        (r"/auth/devices/[^/]+/push-token", {"POST", "DELETE"}),
        (r"/auth/devices/[^/]+/(?:rename|revoke|trust|logout)", {"POST"}),
    )
    return any(method in methods and re.fullmatch(pattern, normalized_path) for pattern, methods in patterns)


def require_auth(required_permission: str | None = None):
    """Route decorator enforcing JWT bearer token authentication and permission checks."""
    def mpesa_setup_access_allowed(path: str, method: str) -> bool:
        normalized_path = path.rstrip("/") or "/"
        exact_methods = {
            "/api/v1/mpesa/configuration": {"GET", "PUT"},
            "/mpesa/configuration": {"GET", "PUT"},
            "/api/v1/mpesa/configuration/test": {"POST"},
            "/mpesa/configuration/test": {"POST"},
            "/api/v1/integrations/mpesa/status": {"GET"},
            "/api/v1/integrations/mpesa/connect": {"POST"},
            "/api/v1/integrations/mpesa/validate": {"POST"},
        }
        return method.upper() in exact_methods.get(normalized_path, set())

    def is_allowed_during_pending_verification(path: str) -> bool:
        return (
            _application_portal_access_allowed(path, request.method)
            or mpesa_setup_access_allowed(path, request.method)
        )

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            authentication_required = auth_required()
            user = getattr(g, "user", None)
            if dev_auth_bypass_active_for_request():
                user = dev_auth_bypass_principal()
                g.user = user
            auth_header = request.headers.get("Authorization", "")
            session_cookie = request.cookies.get("pesaguard_session", "").strip()
            cookie_authenticated = bool(session_cookie and not auth_header)
            if cookie_authenticated:
                if request.method not in {"GET", "HEAD", "OPTIONS"} and not trusted_cookie_auth_origin():
                    return jsonify({
                        "error": "csrf_origin_denied",
                        "message": "This request could not be verified. Reload the page and try again.",
                    }), 403
                auth_header = f"Bearer {session_cookie}"
            api_key = request.headers.get("X-API-Key", "").strip()
            bearer_token = parse_bearer_token(auth_header) if auth_header else None
            if bearer_token and bearer_token.startswith("pgk_"):
                if api_key:
                    return jsonify({"error": "ambiguous_authentication", "message": "Use either bearer or API-key authentication, not both."}), 400
                api_key = bearer_token

            if api_key and (not auth_header or (bearer_token and bearer_token.startswith("pgk_"))):
                user = getattr(g, "user", None) or AuthRBAC.verify_api_key(api_key)
                if user is None:
                    _record_security_event()
                    return jsonify({"error": "invalid_api_key", "message": "API key is invalid, expired, or revoked."}), 401
            elif not auth_header:
                if user is None:
                    if not authentication_required:
                        return f(*args, **kwargs)
                    _record_security_event()
                    return jsonify({
                        "error": "SESSION_EXPIRED",
                        "code": "SESSION_EXPIRED",
                        "message": "Your session expired or is missing. Verify your email to continue.",
                        "next": "/verify-email",
                        "stepUpRequired": True,
                    }), 401

            else:
                user = getattr(g, "user", None)
                if user is None:
                    token = parse_bearer_token(auth_header)
                    if token is None:
                        _record_security_event()
                        return jsonify({
                            "error": "SESSION_EXPIRED",
                            "code": "SESSION_EXPIRED",
                            "message": "Your session expired or is invalid. Verify your email to continue.",
                            "next": "/verify-email",
                            "stepUpRequired": True,
                        }), 401
                    try:
                        is_mfa_enrollment_route = (
                            request.method == "POST"
                            and request.path.rstrip("/").removeprefix("/api/v1") in {
                                "/auth/mfa/enroll",
                                "/auth/mfa/enroll/verify",
                            }
                        )
                        if is_mfa_enrollment_route:
                            user = AuthRBAC.verify_mfa_enrollment_token(token)
                        if user is None:
                            user = AuthRBAC.verify_token(token)
                    except AuthenticationUnavailable:
                        _record_security_event()
                        return jsonify({
                            "error": "authentication_unavailable",
                            "message": "Authentication state is temporarily unavailable.",
                        }), 503
            if not user:
                _record_security_event()
                return jsonify({"error": "SESSION_EXPIRED", "message": "Authentication is required again to continue."}), 401

            if getattr(user, "principal_type", "") == "mfa_enrollment" and not (
                request.method == "POST"
                and request.path.rstrip("/").removeprefix("/api/v1") in {
                    "/auth/mfa/enroll",
                    "/auth/mfa/enroll/verify",
                }
            ):
                _record_security_event()
                return jsonify({"error": "mfa_enrollment_scope_denied", "message": "This credential can only be used to complete authenticator setup."}), 403

            effective_permission = required_permission
            route_exemption = None
            if effective_permission is None:
                try:
                    from pesaguard_backend_pipeline.authorization_policy import (
                        ENDPOINT_EXEMPTIONS,
                        required_permission_for,
                    )
                except ImportError:
                    from authorization_policy import ENDPOINT_EXEMPTIONS, required_permission_for

                route = getattr(request, "url_rule", None)
                route_path = str(getattr(route, "rule", "") or request.path or "").strip()
                if route_path == "/api/v1/auth" or route_path.startswith("/api/v1/auth/"):
                    route_path = route_path.removeprefix("/api/v1")
                route_path = re.sub(r"<(?:string|int|float|uuid):([^<>]+)>", r"<\1>", route_path)
                route_method = "GET" if request.method == "HEAD" else request.method.upper()
                endpoint = f"{route_method} {route_path}"
                effective_permission = required_permission_for(route_method, route_path)
                route_exemption = ENDPOINT_EXEMPTIONS.get(endpoint)
                if effective_permission is None and route_exemption not in {
                    "public",
                    "session",
                    "internal",
                    "service",
                }:
                    _record_security_event()
                    logger.error(
                        "Authenticated route has no authorization policy (method=%s, route=%s).",
                        route_method,
                        route_path or "<unmatched>",
                    )
                    return jsonify({
                        "error": "authorization_policy_unavailable",
                        "message": "Access is temporarily unavailable.",
                    }), 503
                if route_exemption in {"internal", "service"} and getattr(user, "principal_type", "") != "service":
                    _record_security_event()
                    return jsonify({"error": "access_denied", "message": "Access denied."}), 403

            requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
            principal_type_for_scope = getattr(user, "principal_type", "user")
            if (
                requested_tenant
                and requested_tenant != user.tenant_id
                and principal_type_for_scope in {"api_key", "developer_api_key", "service"}
            ):
                _record_security_event()
                return jsonify({
                    "error": "tenant_access_denied",
                    "message": "Access to this tenant scope is forbidden.",
                }), 403

            if (
                getattr(user, "principal_type", "user") == "user"
                and getattr(user, "email_verified", None) is False
            ):
                _record_security_event()
                return jsonify({
                    "error": "email_verification_required",
                    "code": "EMAIL_VERIFICATION_REQUIRED",
                    "message": "Verify your email address before continuing.",
                    "next": "/verify-email",
                    "stepUpRequired": True,
                }), 403

            if (
                getattr(user, "principal_type", "user") == "user"
                and getattr(user, "onboarding_completed", None) is False
                and not _pre_onboarding_access_allowed(request.path, request.method)
                and not _application_portal_access_allowed(request.path, request.method, user)
                and not (
                    request.path.rstrip("/") == "/auth/security/global-revoke"
                    and request.method == "POST"
                    and AuthRBAC.check_permission(user, "manage:settings")
                )
            ):
                _record_security_event()
                return jsonify({
                    "error": "ONBOARDING_REQUIRED",
                    "code": "ONBOARDING_REQUIRED",
                    "message": "Complete onboarding before accessing this resource.",
                    "next": "/onboarding",
                }), 403

            principal_type = getattr(user, "principal_type", "user")
            application_portal_access = (
                principal_type == "user"
                and _application_portal_access_allowed(request.path, request.method, user)
            )
            pre_onboarding_access = (
                principal_type == "user"
                and getattr(user, "onboarding_completed", None) is False
                and _pre_onboarding_access_allowed(request.path, request.method)
            )
            mpesa_setup_access = (
                principal_type == "user"
                and mpesa_setup_access_allowed(request.path, request.method)
            )
            if (
                principal_type != "dev_user"
                and effective_permission != "manage:all_tenants"
                and not application_portal_access
                and not pre_onboarding_access
                and not mpesa_setup_access
            ):
                try:
                    lifecycle_restricted = _organization_lifecycle_restricts_access(user)
                except AuthenticationUnavailable:
                    _record_security_event()
                    return jsonify({
                        "error": "authorization_unavailable",
                        "message": "Workspace access is temporarily unavailable.",
                    }), 503
                if lifecycle_restricted and not (
                    getattr(user, "principal_type", "user") == "user"
                    and (
                        _application_portal_access_allowed(request.path, request.method, user)
                        or mpesa_setup_access
                    )
                ):
                    _record_security_event()
                    return jsonify({
                        "error": "organization_access_restricted",
                        "code": "ORGANIZATION_ACCESS_RESTRICTED",
                        "message": "Workspace access is unavailable. Contact PesaGuard support.",
                    }), 403

            # Suspended organizations still need the restricted application
            # portal for status, support, and personal account security. Keep
            # this exception limited to user sessions and the explicit route
            # allowlist; API keys must never inherit applicant access.
            invitation_acceptance_access = (
                principal_type == "user"
                and request.path.rstrip("/") == "/auth/invitations/accept"
                and request.method == "POST"
            )
            if (
                principal_type in {"user", "api_key", "developer_api_key"}
                and effective_permission != "manage:all_tenants"
                and not AuthRBAC.check_permission(user, "manage:all_tenants")
                and not pre_onboarding_access
                and not application_portal_access
                and not mpesa_setup_access
                and not invitation_acceptance_access
            ):
                try:
                    workspace_access_allowed = _organization_workspace_access_allowed(user)
                except AuthenticationUnavailable:
                    _record_security_event()
                    return jsonify({
                        "error": "authorization_unavailable",
                        "message": "Workspace access is temporarily unavailable.",
                    }), 503
                if not workspace_access_allowed:
                    _record_security_event()
                    return jsonify({
                        "error": "ORGANIZATION_ACCESS_REQUIRED",
                        "code": "ORGANIZATION_ACCESS_REQUIRED",
                        "message": "An active organization membership is required to access this resource.",
                        "next": "/onboarding/status",
                    }), 403

            if (
                getattr(user, "principal_type", "user") == "user"
                and getattr(user, "onboarding_completed", None) is True
                and effective_permission != "manage:all_tenants"
                and request.method not in {"GET", "HEAD", "OPTIONS"}
                and not is_allowed_during_pending_verification(request.path)
                and not application_portal_access
            ):
                try:
                    verification_pending = _organization_verification_is_pending(user)
                except AuthenticationUnavailable:
                    _record_security_event()
                    return jsonify({
                        "error": "authorization_unavailable",
                        "message": "Workspace access is temporarily unavailable.",
                    }), 503
                if verification_pending:
                    _record_security_event()
                    return jsonify({
                        "error": "ORGANIZATION_VERIFICATION_REQUIRED",
                        "code": "ORGANIZATION_VERIFICATION_REQUIRED",
                        "message": "Workspace changes are unavailable until organization verification is complete.",
                    }), 403

            if getattr(user, "principal_type", "") == "developer_api_key" and user.api_key_ip_allowlist:
                try:
                    from pesaguard.core.security.request_security import get_client_ip

                    client_ip = ipaddress.ip_address(get_client_ip(request))
                    ip_permitted = any(
                        client_ip in ipaddress.ip_network(network, strict=False)
                        for network in user.api_key_ip_allowlist
                    )
                except ValueError:
                    ip_permitted = False
                if not ip_permitted:
                    _record_security_event()
                    return jsonify({"error": "ip_not_allowed", "message": "This API key is not allowed from this IP address."}), 403

            if effective_permission:
                try:
                    permitted = AuthRBAC.check_permission(user, effective_permission)
                except AuthenticationUnavailable:
                    _record_security_event()
                    return jsonify({
                        "error": "authorization_unavailable",
                        "message": "Authorization state is temporarily unavailable.",
                    }), 503
                if not permitted:
                    _record_security_event()
                    # Safe denial: internal reason stays server-side; the
                    # caller learns only the mapped public error code.
                    try:
                        from pesaguard_backend_pipeline.authorization_policy import (
                            safe_public_error,
                        )
                    except ImportError:
                        from authorization_policy import safe_public_error
                    internal_reason = (
                        "missing_scope"
                        if effective_permission not in user.permissions
                        else "resource_denied"
                    )
                    logger.warning(
                        "authorization.denied reason=%s user=%s permission=%s",
                        user.user_id, internal_reason, effective_permission,
                    )
                    public_error = safe_public_error(internal_reason)
                    status = 403
                    return jsonify({"error": public_error, "message": "Access denied."}), status
                if (
                    effective_permission == "manage:all_tenants"
                    and getattr(user, "principal_type", "user") == "user"
                ):
                    try:
                        mfa_verified = AuthRBAC.has_verified_mfa_session(user)
                    except AuthenticationUnavailable:
                        _record_security_event()
                        return jsonify({
                            "error": "authorization_unavailable",
                            "message": "Administrator authentication state is temporarily unavailable.",
                        }), 503
                    if not mfa_verified:
                        _record_security_event()
                        return jsonify({
                            "error": "admin_mfa_required",
                            "message": "A verified multi-factor administrator session is required.",
                        }), 403

            g.user = user
            try:
                from pesaguard_backend_pipeline.logging_utils import bind_observability_context
                bind_observability_context(tenant_id=user.tenant_id)
            except Exception:
                logger.debug("Unable to bind authenticated observability context", exc_info=True)
            return f(*args, **kwargs)

        decorated_function.required_permission = required_permission
        return decorated_function

    return decorator


def require_tenant_access():
    """Route decorator enforcing strict tenant boundary isolation matching the caller context."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(g, "user") or g.user is None:
                return jsonify({"error": "not_authenticated", "message": "Authentication required."}), 401

            json_payload = request.get_json(silent=True) or {}
            tenant_id = (
                (request.view_args or {}).get("tenant_id")
                or json_payload.get("tenant_id")
                or request.args.get("tenant_id")
            )

            if not tenant_id:
                return jsonify({"error": "missing_tenant_id", "message": "tenant_id parameter is required."}), 400

            if not _valid_tenant_id(tenant_id):
                return jsonify({"error": "invalid_tenant_id", "message": "tenant_id has an invalid format."}), 400

            try:
                tenant_access = AuthRBAC.check_tenant_access(g.user, tenant_id)
            except AuthenticationUnavailable:
                _record_security_event()
                return jsonify({
                    "error": "authorization_unavailable",
                    "message": "Authorization state is temporarily unavailable.",
                }), 503
            if not tenant_access:
                _record_security_event()
                logger.warning("Tenant access violation attempt by user %s on tenant %s", g.user.user_id, tenant_id)
                return jsonify({"error": "tenant_access_denied", "message": "Access to this tenant scope is forbidden."}), 403

            return f(*args, **kwargs)

        return decorated_function

    return decorator


def require_resource_access(required_permission: str, resource_id_argument: str = "resource_id"):
    """Enforce permission + tenant ownership bound to the exact resource ID.

    Deny by default: missing auth -> 401 authentication_required; missing
    scope -> 403 insufficient_scope; tenant/resource mismatch -> 404
    resource_not_found (no existence oracle); internal details stay in logs.
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = getattr(g, "user", None)
            resource_id = kwargs.get(resource_id_argument) or (request.view_args or {}).get(resource_id_argument)
            if user is None:
                return jsonify({"error": "authentication_required", "message": "Authentication is required."}), 401
            if not isinstance(resource_id, str) or not resource_id.strip():
                return jsonify({"error": "resource_not_found", "message": "The requested resource was not found."}), 404
            try:
                permitted = AuthRBAC.check_resource_permission(user, required_permission, resource_id)
            except AuthenticationUnavailable:
                _record_security_event()
                return jsonify({
                    "error": "authorization_unavailable",
                    "message": "Authorization state is temporarily unavailable.",
                }), 503
            if not permitted:
                _record_security_event()
                logger.warning(
                    "authorization.denied reason=resource_denied user=%s permission=%s",
                    getattr(user, "user_id", "unknown"), required_permission,
                )
                if not AuthRBAC.check_permission(user, required_permission):
                    return jsonify({"error": "insufficient_scope", "message": "The credential lacks the required scope."}), 403
                return jsonify({"error": "resource_not_found", "message": "The requested resource was not found."}), 404
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def get_current_user() -> User | None:
    """Retrieve the authenticated User principal from the Flask request context."""
    return getattr(g, "user", None)
