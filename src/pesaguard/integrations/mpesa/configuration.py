from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from communications.urls import app_url
from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pesaguard_backend_pipeline.models import (
    MpesaCallbackInboxEvent,
    MpesaIntegration,
    Organization,
    PaymentProvider,
    Transaction,
    UserAccount,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

_MAX_INGESTION_EVIDENCE_EVENTS = 50
_SECRET_FIELDS = (
    "consumer_key",
    "consumer_secret",
    "passkey",
    "callback_secret",
    "security_credential",
)
_VALIDATION_FAILURE_DETAILS = {
    "invalid_environment": (
        "Environment",
        "Select Sandbox or Production and save the configuration.",
    ),
    "environment_mismatch": (
        "Environment",
        "Save the configuration for the environment you want to test.",
    ),
    "configuration_incomplete": (
        "Required configuration fields",
        "Complete the shortcode, business name, credentials, and callback settings.",
    ),
    "callback_url_not_configured": (
        "Callback URL",
        "Configure a public HTTPS callback URL and retry the connection test.",
    ),
    "daraja_credentials_rejected": (
        "Daraja credentials",
        "Check that the consumer key and secret match the selected environment.",
    ),
    "c2b_callback_registration_failed": (
        "C2B callback registration",
        "Check the public HTTPS callback URL and shortcode permissions, then retry.",
    ),
    "daraja_unavailable": (
        "Daraja connection",
        "Check the connection and configuration, then retry when Daraja is available.",
    ),
    "daraja_response_invalid": (
        "Daraja response",
        "Check the configuration and retry the connection test.",
    ),
}
logger = logging.getLogger("pesaguard.mpesa_configuration")


class MpesaConfigurationError(Exception):
    """A safe, user-presentable M-Pesa configuration failure."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def _queue_integration_catalog_email(
    session: Session,
    *,
    tenant_id: str,
    actor_id: str,
    organization_name: str,
    key: str,
    event_id: str,
    event_timestamp: datetime,
    details: dict[str, object],
) -> None:
    account = session.query(UserAccount).filter_by(
        id=actor_id,
        tenant_id=tenant_id,
    ).first()
    attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
    if (
        account is None
        or attributes.get("email_verified") is not True
        or not isinstance(account.email, str)
        or account.status != "active"
    ):
        return
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    queue_catalog_email_for_account(
        session,
        key=key,
        tenant_id=tenant_id,
        account=account,
        event_id=event_id,
        event_timestamp=event_timestamp,
        details={"organization_name": organization_name, **details},
        idempotency_key=f"email-catalog:{key}:{event_id}",
    )


class MpesaConfigurationService:
    def __init__(
        self,
        session_factory: sessionmaker,
        *,
        request_url: Callable[[Request, float], bytes] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.request_url = request_url or self._request_url

    @staticmethod
    def _request_url(request: Request, timeout: float) -> bytes:
        with urlopen(request, timeout=timeout) as response:
            return response.read(64 * 1024)

    @staticmethod
    def _key() -> tuple[bytes, int]:
        configured = os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "").strip()
        if not configured:
            raise MpesaConfigurationError(
                "encryption_not_configured",
                "M-Pesa credential encryption is not configured on this server.",
                503,
            )
        try:
            if re.fullmatch(r"[0-9a-fA-F]{64}", configured):
                key = bytes.fromhex(configured)
            else:
                try:
                    key = base64.urlsafe_b64decode(configured + "=" * (-len(configured) % 4))
                except (ValueError, TypeError):
                    key = configured.encode("utf-8")
                if len(key) != 32:
                    key = configured.encode("utf-8")
            version = int(os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1"))
        except (ValueError, TypeError):
            raise MpesaConfigurationError(
                "encryption_not_configured",
                "The M-Pesa credential encryption key is invalid.",
                503,
            ) from None
        if len(key) != 32 or version < 1:
            raise MpesaConfigurationError(
                "encryption_not_configured",
                "The M-Pesa credential encryption key must be a 32-byte key with a positive version.",
                503,
            )
        return key, version

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

    @staticmethod
    def _decode(value: str) -> bytes:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    def _encrypt(self, provider_id: str, field: str, value: str) -> dict[str, Any]:
        key, version = self._key()
        iv = os.urandom(12)
        sealed = AESGCM(key).encrypt(
            iv,
            value.encode("utf-8"),
            f"pesaguard:mpesa:{provider_id}:{field}".encode(),
        )
        return {
            "algorithm": "AES-256-GCM",
            "key_version": version,
            "iv": self._encode(iv),
            "auth_tag": self._encode(sealed[-16:]),
            "ciphertext": self._encode(sealed[:-16]),
        }

    def _decrypt(self, provider_id: str, field: str, envelope: object) -> str:
        if not isinstance(envelope, dict) or envelope.get("algorithm") != "AES-256-GCM":
            raise MpesaConfigurationError(
                "credential_decryption_failed",
                "Saved M-Pesa credentials could not be decrypted.",
                503,
            )
        key, version = self._key()
        envelope_version = envelope.get("key_version")
        encryption_key = key
        if envelope_version != version:
            previous = os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS", "").strip()
            previous_version = int(os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION", "0"))
            if not previous or envelope_version != previous_version:
                raise MpesaConfigurationError(
                    "encryption_key_version_unavailable",
                    "The encryption key version for this M-Pesa configuration is unavailable.",
                    503,
                )
            try:
                if re.fullmatch(r"[0-9a-fA-F]{64}", previous):
                    encryption_key = bytes.fromhex(previous)
                else:
                    encryption_key = base64.urlsafe_b64decode(previous + "=" * (-len(previous) % 4))
            except (ValueError, TypeError):
                raise MpesaConfigurationError(
                    "encryption_key_version_unavailable",
                    "The previous M-Pesa credential encryption key is invalid.",
                    503,
                ) from None
        if len(encryption_key) != 32:
            raise MpesaConfigurationError(
                "encryption_key_version_unavailable",
                "The encryption key version for this M-Pesa configuration is unavailable.",
                503,
            )
        try:
            plaintext = AESGCM(encryption_key).decrypt(
                self._decode(str(envelope["iv"])),
                self._decode(str(envelope["ciphertext"])) + self._decode(str(envelope["auth_tag"])),
                f"pesaguard:mpesa:{provider_id}:{field}".encode(),
            )
            return plaintext.decode("utf-8")
        except (KeyError, ValueError, TypeError, InvalidTag, UnicodeDecodeError):
            raise MpesaConfigurationError(
                "credential_decryption_failed",
                "Saved M-Pesa credentials could not be decrypted.",
                503,
            ) from None

    @classmethod
    def fingerprint(cls, value: str, *, purpose: str) -> str:
        key, _ = cls._key()
        return hmac.new(
            key,
            f"pesaguard:mpesa:{purpose}:{value}".encode(),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _find(
        session: Session,
        tenant_id: str,
        account_type: str | None = None,
        environment: str | None = None,
        organization_id: str | None = None,
    ) -> PaymentProvider | None:
        if not organization_id:
            return None
        query = session.query(PaymentProvider).filter(
            PaymentProvider.tenant_id == tenant_id,
            PaymentProvider.provider_type == "mpesa",
            PaymentProvider.organization_id == organization_id,
        )
        providers = query.order_by(
            PaymentProvider.updated_at.desc(), PaymentProvider.id.desc()
        ).all()
        return next(
            (
                provider
                for provider in providers
                if (
                    account_type is None
                    or str((provider.account_configuration or {}).get("account_type") or "PAYBILL")
                    == account_type
                )
                and (
                    environment is None
                    or str((provider.api_configuration or {}).get("environment") or "sandbox")
                    == environment
                )
            ),
            None,
        )

    @staticmethod
    def _callback_base_url(configured_url: str | None = None) -> str:
        base_url = str(
            configured_url or os.getenv(
                "PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke"
            )
        ).strip().rstrip("/")
        parsed = None
        try:
            parsed = urlsplit(base_url)
            host = (parsed.hostname or "").rstrip(".").lower()
            port = parsed.port
        except ValueError:
            host = ""
            port = None
        try:
            ip = ipaddress.ip_address(host) if host else None
        except ValueError:
            ip = None
        is_local_host = (
            host == "localhost"
            or host.endswith((".localhost", ".local"))
            or (ip is not None and (
                ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified
            ))
        )
        if (
            parsed is None
            or parsed.scheme != "https"
            or not host
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or port == 0
            or is_local_host
        ):
            raise MpesaConfigurationError(
                "callback_url_not_configured",
                "Use a public HTTPS callback address. For local testing, use your secure tunnel address.",
                400,
            )
        return base_url

    @classmethod
    def _callback_urls(
        cls,
        environment: str | None = None,
        callback_base_url: str | None = None,
        callback_token: str | None = None,
    ) -> dict[str, str]:
        configured_base = str(callback_base_url or "").strip()
        if environment == "sandbox" and cls._is_local_development() and not configured_base:
            configured_base = os.getenv("PESAGUARD_PUBLIC_API_BASE_URL", "").strip()
            try:
                configured_host = (urlsplit(configured_base).hostname or "").lower()
            except ValueError:
                configured_host = ""
            if (
                not configured_base
                or configured_host == "pesaguard.co.ke"
                or configured_host.endswith(".pesaguard.co.ke")
            ):
                return {}
        base_url = cls._callback_base_url(configured_base or None)
        root = f"{base_url}/webhook/mpesa"
        if environment in {"sandbox", "production"}:
            root = f"{root}/{environment}"
        token_query = f"?{urlencode({'token': callback_token})}" if callback_token else ""
        return {
            "c2bConfirmation": f"{root}/confirmation{token_query}",
            "c2bValidation": f"{root}/validation{token_query}",
        }

    @staticmethod
    def _is_local_development() -> bool:
        return os.getenv("PESAGUARD_ENVIRONMENT", "").strip().lower() in {
            "development",
            "dev",
        }

    @staticmethod
    def _local_sandbox_credentials() -> dict[str, str] | None:
        if not MpesaConfigurationService._is_local_development():
            return None

        sandbox_key = os.getenv("DARAJA_SANDBOX_CONSUMER_KEY", "").strip()
        sandbox_secret = os.getenv("DARAJA_SANDBOX_CONSUMER_SECRET", "").strip()
        sandbox_base = os.getenv("DARAJA_SANDBOX_BASE_URL", "").strip()
        shared_base = os.getenv("DARAJA_BASE_URL", "").strip()

        if sandbox_key or sandbox_secret:
            configured_base = sandbox_base or (
                shared_base if shared_base and not sandbox_key else ""
            )
        else:
            configured_base = shared_base

        if configured_base:
            try:
                parsed = urlsplit(configured_base)
                base_host = (parsed.hostname or "").lower()
            except ValueError:
                return None
            if parsed.scheme != "https" or base_host != "sandbox.safaricom.co.ke":
                return None
        elif not (sandbox_key and sandbox_secret):
            return None

        if sandbox_key or sandbox_secret:
            if not (sandbox_key and sandbox_secret):
                return None
            return {
                "consumer_key": sandbox_key,
                "consumer_secret": sandbox_secret,
            }

        consumer_key = os.getenv("DARAJA_CONSUMER_KEY", "").strip()
        consumer_secret = os.getenv("DARAJA_CONSUMER_SECRET", "").strip()
        if not consumer_key or not consumer_secret:
            return None
        return {
            "consumer_key": consumer_key,
            "consumer_secret": consumer_secret,
        }

    @classmethod
    def _has_local_sandbox_credentials(cls) -> bool:
        return cls._local_sandbox_credentials() is not None

    def _public(
        self,
        provider: PaymentProvider | None,
        tenant_id: str,
        account_type: str | None = None,
    ) -> dict[str, Any]:
        if provider is None:
            return {
                "id": "",
                "isConfigured": False,
                "environment": "sandbox",
                "accountType": account_type or "PAYBILL",
                "shortcode": "",
                "shortcodeMasked": "",
                "consumerKeyLast4": "",
                "credentialsConfigured": {
                    "consumerKey": False,
                    "consumerSecret": False,
                    "passkey": False,
                    "securityCredential": False,
                },
                "callbackUrls": {},
                "callbackStatus": "not_registered",
                "transactionIngestionStatus": "not_observed",
                "status": "not_configured",
                "environmentCredentialsAvailable": self._has_local_sandbox_credentials(),
                "draftSaved": False,
                "businessName": "",
                "callbackUrl": "",
            }
        account = provider.account_configuration or {}
        api = provider.api_configuration or {}
        credentials = provider.credentials or {}
        credentials_saved = all(
            isinstance(credentials.get(field), dict)
            for field in _SECRET_FIELDS[:2]
        )
        shortcode = str(account.get("shortcode") or "")
        callback_status = str((provider.health_details or {}).get("callback_status") or "not_registered")
        environment = str(api.get("environment") or "sandbox")
        configured = (
            credentials_saved
            and provider.status == "active"
            and provider.connection_status == "connected"
            and callback_status in {"registered", "received"}
        )
        status = (
            "live_verified" if callback_status == "received" and environment == "production"
            else "sandbox_verified" if callback_status == "received"
            else "verification_failed" if provider.connection_status == "failed"
            else "pending_callback" if credentials_saved
            else "not_configured"
        )
        last4 = str((provider.provider_metadata or {}).get("consumer_key_last4") or "")
        return {
            "id": provider.id,
            "isConfigured": configured,
            "environment": environment,
            "accountType": account.get("account_type", "PAYBILL"),
            "shortcode": shortcode,
            "shortcodeMasked": f"••••{shortcode[-2:]}" if shortcode else "",
            "consumerKeyLast4": last4,
            "credentialsConfigured": {
                "consumerKey": isinstance(credentials.get("consumer_key"), dict),
                "consumerSecret": isinstance(credentials.get("consumer_secret"), dict),
                "passkey": isinstance(credentials.get("passkey"), dict),
                "callbackSecret": isinstance(credentials.get("callback_secret"), dict),
                "securityCredential": isinstance(credentials.get("security_credential"), dict),
            },
            "callbackUrls": self._callback_urls(
                environment, str(account.get("callback_url") or "")
            ),
            "callbackStatus": callback_status,
            "transactionIngestionStatus": "not_observed",
            "status": status,
            "environmentCredentialsAvailable": (
                environment == "sandbox" and self._has_local_sandbox_credentials()
            ),
            "draftSaved": bool((provider.provider_metadata or {}).get("mpesa_draft")),
            "initiatorName": str(account.get("initiator_name") or ""),
            "businessName": str(account.get("business_identifier_name") or ""),
            "callbackUrl": str(account.get("callback_url") or ""),
            "autoReconciliation": account.get("auto_reconciliation", True) is not False,
        }

    @staticmethod
    def _transaction_ingestion_status(session: Session, provider: PaymentProvider) -> str:
        """Require current, scope-matched callback and ledger evidence; return no customer data."""
        health = provider.health_details or {}
        environment = (provider.api_configuration or {}).get("environment")
        shortcode = (provider.account_configuration or {}).get("shortcode")
        if (
            provider.status != "active"
            or provider.connection_status != "connected"
            or health.get("check") != "daraja_callback_registration"
            or health.get("environment") != environment
            or health.get("callback_status") != "received"
            or environment not in {"sandbox", "production"}
            or not provider.organization_id
            or not shortcode
        ):
            return "not_observed"
        # The generic provider health API can change connection_checked_at.
        # Only the successful Daraja registration marker may start this window.
        registered_at = health.get("callback_registered_at") or health.get("checked_at")
        if not isinstance(registered_at, str):
            return "not_observed"
        try:
            checked_at = datetime.fromisoformat(registered_at)
        except ValueError:
            return "not_observed"
        if checked_at.utcoffset() is None:
            return "not_observed"

        integration_id = (
            session.query(MpesaIntegration.id)
            .filter_by(
                provider_id=provider.id,
                tenant_id=provider.tenant_id,
                organization_id=provider.organization_id,
                environment=environment,
                shortcode=shortcode,
            )
            .scalar()
        )
        if not integration_id:
            return "not_observed"
        # The tenant/status/received_at index supplies recent candidates. Limit
        # ledger lookups even with a high-volume or historically messy account.
        evidence = (
            session.query(
                MpesaCallbackInboxEvent.provider_transaction_id,
                MpesaCallbackInboxEvent.received_at,
            )
            .filter(
                MpesaCallbackInboxEvent.tenant_id == provider.tenant_id,
                MpesaCallbackInboxEvent.organization_id == provider.organization_id,
                MpesaCallbackInboxEvent.integration_id == integration_id,
                MpesaCallbackInboxEvent.environment == environment,
                MpesaCallbackInboxEvent.provider_account_scope == f"{environment}:{integration_id}",
                MpesaCallbackInboxEvent.status == "processed",
                MpesaCallbackInboxEvent.received_at >= checked_at,
            )
            .order_by(MpesaCallbackInboxEvent.received_at.desc())
            .limit(_MAX_INGESTION_EVIDENCE_EVENTS)
            .subquery()
        )
        transaction = (
            session.query(Transaction.id)
            .join(evidence, evidence.c.provider_transaction_id == Transaction.provider_transaction_id)
            .filter(
                Transaction.tenant_id == provider.tenant_id,
                Transaction.organization_id == provider.organization_id,
                Transaction.provider == "mpesa",
                Transaction.provider_account_id == integration_id,
                Transaction.business_short_code == shortcode,
                Transaction.created_at >= evidence.c.received_at,
                Transaction.status.notin_(("FAILED", "REJECTED")),
                Transaction.lifecycle_stage.notin_(("DELETED", "QUARANTINED")),
            )
            .first()
        )
        return "recorded" if transaction is not None else "not_observed"

    def get(
        self,
        tenant_id: str,
        account_type: str | None = None,
        environment: str | None = None,
        *,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        session = self.session_factory()
        try:
            provider = self._find(
                session, tenant_id, account_type, environment, organization_id
            )
            result = self._public(provider, tenant_id, account_type)
            if provider is None:
                if environment is not None:
                    result["environment"] = environment
                    if environment != "sandbox":
                        result["environmentCredentialsAvailable"] = False
            else:
                try:
                    result["transactionIngestionStatus"] = self._transaction_ingestion_status(
                        session, provider
                    )
                except SQLAlchemyError as error:
                    # Missing/temporarily unavailable evidence must not break the
                    # setup screen or be mistaken for a recorded transaction.
                    logger.warning(
                        "M-Pesa transaction ingestion evidence unavailable (error_type=%s).",
                        type(error).__name__,
                    )
                    result["transactionIngestionStatus"] = "unavailable"
            return result
        finally:
            session.close()

    def save(
        self,
        tenant_id: str,
        actor_id: str,
        payload: dict[str, Any],
        *,
        draft: bool = False,
        request_id: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        if not organization_id:
            raise MpesaConfigurationError(
                "organization_required",
                "An organization is required to save M-Pesa configuration.",
                404,
            )
        session = self.session_factory()
        try:
            account_type = str(payload.get("account_type") or "PAYBILL")
            environment = str(payload.get("environment") or "sandbox")
            provider = self._find(
                session, tenant_id, account_type, environment, organization_id
            )
            if provider is None:
                provider = PaymentProvider(
                    id=f"provider_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    name="M-Pesa Buy Goods Till" if account_type == "BUY_GOODS" else "M-Pesa Paybill",
                    provider_type="mpesa",
                    status="inactive",
                    credentials={},
                    account_configuration={},
                    api_configuration={},
                    provider_metadata={},
                    supported_currencies=["KES"],
                    capabilities=["c2b", "stk"],
                    webhook_configuration={},
                    health_details={},
                )
                session.add(provider)
                session.flush()

            credentials = dict(provider.credentials or {})
            account = dict(provider.account_configuration or {})
            api = dict(provider.api_configuration or {})
            metadata = dict(provider.provider_metadata or {})
            for field in _SECRET_FIELDS:
                value = payload.get(field)
                if isinstance(value, str) and value.strip():
                    credentials[field] = self._encrypt(provider.id, field, value.strip())
            for field, column in (
                ("account_type", "account_type"),
                ("shortcode", "shortcode"),
                ("business_identifier_name", "business_identifier_name"),
                ("initiator_name", "initiator_name"),
                ("callback_url", "callback_url"),
            ):
                if field in payload:
                    account[column] = payload[field]
            if "auto_reconciliation" in payload:
                account["auto_reconciliation"] = payload["auto_reconciliation"]
            if payload.get("account_type") == "BUY_GOODS" and payload.get("shortcode"):
                account["till_number"] = payload["shortcode"]
            elif payload.get("account_type") == "PAYBILL" and payload.get("shortcode"):
                account["paybill"] = payload["shortcode"]
            if "environment" in payload:
                api["environment"] = payload["environment"]

            callback_urls = self._callback_urls(
                environment, str(account.get("callback_url") or "")
            )
            provider.credentials = credentials
            provider.account_configuration = account
            provider.api_configuration = api
            provider.provider_metadata = {
                **metadata,
                "consumer_key_last4": (
                    payload["consumer_key"].strip()[-4:]
                    if isinstance(payload.get("consumer_key"), str) and payload["consumer_key"].strip()
                    else metadata.get("consumer_key_last4", "")
                ),
                "mpesa_draft": draft,
            }
            provider.webhook_configuration = callback_urls
            provider.status = "inactive"
            provider.connection_status = "unknown"
            provider.health_status = "unknown"
            provider.health_details = {"callback_status": "not_registered"}
            provider.updated_at = datetime.now(UTC)
            self._audit(
                session,
                tenant_id,
                actor_id,
                "configuration.updated" if metadata else "configuration.created",
                provider,
                request_id,
            )
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one_or_none()
            if not draft and organization is not None:
                _queue_integration_catalog_email(
                    session,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    organization_name=organization.name,
                    key="mpesa_configuration_saved",
                    event_id=(
                        f"{provider.id}:configuration:"
                        f"{provider.updated_at.strftime('%Y%m%dT%H%M%S%fZ')}"
                    ),
                    event_timestamp=provider.updated_at,
                    details={
                        "integration_reference": provider.id,
                        "environment_sandbox_or_production": environment.capitalize(),
                        "masked_shortcode_identifier": (
                            f"****{str(account.get('shortcode') or '')[-2:]}"
                            if account.get("shortcode")
                            else "Not configured"
                        ),
                        "configuration_timestamp": provider.updated_at,
                        "configuration_status": "Saved; inactive until connection validation succeeds.",
                        "validation_status": "Not yet validated.",
                        "next_step": "Test the connection to validate credentials and callback registration.",
                    },
                )
            session.commit()
            session.refresh(provider)
            return self._public(provider, tenant_id)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _audit(
        self,
        session: Session,
        tenant_id: str,
        actor_id: str,
        action: str,
        provider: PaymentProvider,
        request_id: str | None,
    ) -> None:
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id=tenant_id,
                actor=actor_id,
                actor_id=actor_id,
                actor_type="user",
                action=action,
                category="configuration",
                outcome="success",
                resource_type="mpesa_configuration",
                resource_id=provider.id,
                request_id=request_id,
                idempotency_key=f"mpesa:{provider.id}:{action}:{uuid.uuid4().hex}",
                details={
                    "organization_id": tenant_id,
                    "environment": (provider.api_configuration or {}).get("environment", "sandbox"),
                    "account_type": (provider.account_configuration or {}).get("account_type", "PAYBILL"),
                },
            ),
        )

    def test_connection(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        request_id: str | None = None,
        environment: str,
        account_type: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            return self._test_connection_impl(
                tenant_id,
                actor_id,
                request_id=request_id,
                environment=environment,
                account_type=account_type,
                organization_id=organization_id,
            )
        except MpesaConfigurationError as error:
            if error.code in _VALIDATION_FAILURE_DETAILS and organization_id:
                try:
                    self._queue_validation_failure_email(
                        tenant_id=tenant_id,
                        actor_id=actor_id,
                        environment=environment,
                        account_type=account_type,
                        organization_id=organization_id,
                        error_code=error.code,
                    )
                except (ValueError, SQLAlchemyError) as queue_error:
                    logger.warning(
                        "M-Pesa validation email could not be queued (tenant_id=%s, error_type=%s).",
                        tenant_id,
                        type(queue_error).__name__,
                    )
            raise

    def _queue_validation_failure_email(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        environment: str,
        account_type: str | None,
        organization_id: str,
        error_code: str,
    ) -> None:
        category, corrective_instructions = _VALIDATION_FAILURE_DETAILS[error_code]
        session = self.session_factory()
        try:
            provider = self._find(
                session,
                tenant_id,
                account_type,
                environment,
                organization_id,
            ) or self._find(
                session,
                tenant_id,
                account_type,
                organization_id=organization_id,
            )
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one_or_none()
            if provider is None or organization is None:
                return
            timestamp = datetime.now(UTC)
            _queue_integration_catalog_email(
                session,
                tenant_id=tenant_id,
                actor_id=actor_id,
                organization_name=organization.name,
                key="mpesa_configuration_validation_failed",
                event_id=(
                    f"{provider.id}:validation_failed:"
                    f"{timestamp.strftime('%Y%m%dT%H%M%S%fZ')}"
                ),
                event_timestamp=timestamp,
                details={
                    "integration_reference": provider.id,
                    "environment": (
                        environment.capitalize()
                        if environment in {"sandbox", "production"}
                        else "Selected environment"
                    ),
                    "validation_timestamp": timestamp,
                    "failed_validation_category": category,
                    "safe_error_description": (
                        f"The {category.lower()} check did not pass."
                    ),
                    "configuration_field_requiring_attention": category,
                    "corrective_instructions": corrective_instructions,
                    "retry_link": app_url("/dashboard"),
                },
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _test_connection_impl(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        request_id: str | None = None,
        environment: str,
        account_type: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        if not organization_id:
            raise MpesaConfigurationError(
                "configuration_not_found",
                "M-Pesa configuration not found.",
                404,
            )
        session = self.session_factory()
        try:
            provider = self._find(
                session, tenant_id, account_type, environment, organization_id
            )
            if provider is None:
                provider = self._find(
                    session, tenant_id, account_type, organization_id=organization_id
                )
            if provider is None:
                raise MpesaConfigurationError(
                    "configuration_not_found",
                    "Save the M-Pesa configuration before testing the connection.",
                    404,
                )
            if environment not in {"sandbox", "production"}:
                raise MpesaConfigurationError(
                    "invalid_environment",
                    "Choose Sandbox or Production before testing the connection.",
                    400,
                )
            environment_label = "Sandbox" if environment == "sandbox" else "Production"
            callback_guidance = (
                "Check that the callback address is publicly reachable over HTTPS "
                "(use a secure public HTTPS tunnel for local Sandbox testing) "
                "and that the shortcode supports C2B in Sandbox."
                if environment == "sandbox"
                else "Check your production HTTPS callback address and confirm the live shortcode is approved for C2B."
            )
            configured_environment = (provider.api_configuration or {}).get("environment")
            if configured_environment != environment:
                raise MpesaConfigurationError(
                    "environment_mismatch",
                    "The selected environment does not match the saved configuration. Save it before testing.",
                    409,
                )
            credentials = dict(provider.credentials or {})
            snapshot = {field: credentials.get(field) for field in _SECRET_FIELDS}
            account = dict(provider.account_configuration or {})
            if (
                environment not in {"sandbox", "production"}
                or not re.fullmatch(r"[0-9]{5,7}", str(account.get("shortcode") or ""))
                or not str(account.get("business_identifier_name") or "").strip()
            ):
                raise MpesaConfigurationError(
                    "configuration_incomplete",
                    "Complete the shortcode, business name and environment before testing.",
                )
            provider_id = provider.id
            shortcode = str(account["shortcode"])
            callback_base_url = str(account.get("callback_url") or "")
            callback_urls = self._callback_urls(environment, callback_base_url)
            if not callback_urls:
                raise MpesaConfigurationError(
                    "callback_url_not_configured",
                    "Set the public HTTPS address of your local tunnel before testing C2B callbacks.",
                )
            callback_secret_record = snapshot.get("callback_secret")
            if not isinstance(callback_secret_record, dict):
                callback_secret = secrets.token_urlsafe(32)
                callback_secret_record = self._encrypt(
                    provider.id,
                    "callback_secret",
                    callback_secret,
                )
                credentials["callback_secret"] = callback_secret_record
                provider.credentials = credentials
                provider.updated_at = datetime.now(UTC)
                session.commit()
                snapshot["callback_secret"] = callback_secret_record
            else:
                callback_secret = self._decrypt(
                    provider.id,
                    "callback_secret",
                    callback_secret_record,
                )
            callback_urls = self._callback_urls(
                environment,
                callback_base_url,
                callback_secret,
            )
            stored_credentials_available = all(
                isinstance(snapshot[field], dict) for field in _SECRET_FIELDS[:2]
            )
            if stored_credentials_available:
                values = {
                    field: self._decrypt(provider_id, field, snapshot[field])
                    for field in _SECRET_FIELDS[:2]
                }
            elif environment == "sandbox" and self._local_sandbox_credentials():
                values = self._local_sandbox_credentials()
            else:
                raise MpesaConfigurationError(
                    "configuration_incomplete",
                    (
                        "Add the Sandbox Consumer Key and Consumer Secret. "
                        "Local development may use explicitly configured Sandbox credentials."
                        if environment == "sandbox"
                        else "Add the Production Consumer Key and Consumer Secret from your approved Daraja application."
                    ),
                )
        finally:
            session.close()

        host = "sandbox.safaricom.co.ke" if environment == "sandbox" else "api.safaricom.co.ke"
        token_url = f"https://{host}/oauth/v1/generate?grant_type=client_credentials"
        authorization = base64.b64encode(
            f"{values['consumer_key']}:{values['consumer_secret']}".encode()
        ).decode("ascii")
        phase = "oauth"
        try:
            token_request = Request(
                token_url,
                headers={"Authorization": f"Basic {authorization}", "Accept": "application/json"},
            )
            token_payload = json.loads(self.request_url(token_request, 10).decode("utf-8"))
            access_token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("invalid token response")
            phase = "callback_registration"
            register_request = Request(
                f"https://{host}/mpesa/c2b/v2/registerurl",
                data=json.dumps({
                    "ShortCode": shortcode,
                    "ResponseType": "Completed",
                    "ConfirmationURL": callback_urls["c2bConfirmation"],
                    "ValidationURL": callback_urls["c2bValidation"],
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            registration = json.loads(self.request_url(register_request, 10).decode("utf-8"))
            if not isinstance(registration, dict) or str(registration.get("ResponseCode")) != "0":
                raise MpesaConfigurationError(
                    "c2b_callback_registration_failed",
                    f"Daraja could not register {environment_label} C2B callbacks. {callback_guidance}",
                    502,
                )
        except MpesaConfigurationError:
            raise
        except HTTPError as error:
            if phase == "oauth" and error.code in {401, 403}:
                code = "daraja_credentials_rejected"
                message = (
                    f"Daraja {environment_label} did not accept these credentials. "
                    f"Check that the Consumer Key and Consumer Secret are for {environment_label}."
                )
            elif phase == "callback_registration":
                code = "c2b_callback_registration_failed"
                message = f"Daraja could not register {environment_label} C2B callbacks. {callback_guidance}"
            else:
                code = "daraja_unavailable"
                message = f"Daraja {environment_label} could not complete the connection check. Try again shortly."
            raise MpesaConfigurationError(code, message, 502) from None
        except (URLError, TimeoutError, OSError):
            code = "daraja_unavailable" if phase == "oauth" else "c2b_callback_registration_failed"
            message = (
                f"Daraja {environment_label} could not be reached. Try again shortly."
                if phase == "oauth"
                else f"Daraja could not register {environment_label} C2B callbacks. {callback_guidance}"
            )
            raise MpesaConfigurationError(code, message, 502) from None
        except (ValueError, TypeError, json.JSONDecodeError):
            code = "daraja_response_invalid" if phase == "oauth" else "c2b_callback_registration_failed"
            message = (
                f"Daraja {environment_label} returned an unexpected response. Try again shortly."
                if phase == "oauth"
                else f"Daraja could not register {environment_label} C2B callbacks. {callback_guidance}"
            )
            raise MpesaConfigurationError(
                code,
                message,
                502,
            ) from None
        finally:
            values.clear()

        session = self.session_factory()
        try:
            provider = (
                session.query(PaymentProvider)
                .filter(
                    PaymentProvider.id == provider_id,
                    PaymentProvider.tenant_id == tenant_id,
                    PaymentProvider.provider_type == "mpesa",
                    *(
                        [PaymentProvider.organization_id == organization_id]
                        if organization_id is not None else []
                    ),
                )
                .with_for_update()
                .first()
            )
            if provider is None:
                raise MpesaConfigurationError("configuration_not_found", "M-Pesa configuration not found.", 404)
            if any((provider.credentials or {}).get(field) != snapshot[field] for field in _SECRET_FIELDS):
                raise MpesaConfigurationError(
                    "configuration_changed",
                    "The M-Pesa credentials changed during the connection test. Test the latest configuration again.",
                    409,
                )
            current_account = dict(provider.account_configuration or {})
            if (
                str(current_account.get("shortcode") or "") != shortcode
                or str(current_account.get("callback_url") or "") != callback_base_url
            ):
                raise MpesaConfigurationError(
                    "configuration_changed",
                    "The M-Pesa settings changed during the connection test. Test the latest configuration again.",
                    409,
                )
            previously_connected = provider.connection_status == "connected"
            provider.status = "active"
            provider.connection_status = "connected"
            provider.connection_checked_at = datetime.now(UTC)
            api_configuration = dict(provider.api_configuration or {})
            api_configuration["environment"] = environment
            provider.api_configuration = api_configuration
            provider.health_status = "degraded"
            provider.health_details = {
                "check": "daraja_callback_registration",
                "environment": environment,
                "callback_status": "registered",
                "callback_auth_mode": "token",
                "callback_registered_at": provider.connection_checked_at.isoformat(),
                "checked_at": provider.connection_checked_at.isoformat(),
            }
            provider.updated_at = provider.connection_checked_at
            self._audit(session, tenant_id, actor_id, "configuration.updated", provider, request_id)
            if not previously_connected:
                organization = session.query(Organization).filter_by(
                    id=organization_id,
                    tenant_id=tenant_id,
                ).one_or_none()
                if organization is not None:
                    _queue_integration_catalog_email(
                        session,
                        tenant_id=tenant_id,
                        actor_id=actor_id,
                        organization_name=organization.name,
                        key="mpesa_connection_established",
                        event_id=(
                            f"{provider.id}:connected:"
                            f"{provider.connection_checked_at.strftime('%Y%m%dT%H%M%S%fZ')}"
                        ),
                        event_timestamp=provider.connection_checked_at,
                        details={
                            "integration_reference": provider.id,
                            "environment": environment.capitalize(),
                            "connection_confirmation": "Daraja accepted the credentials and registered C2B callbacks.",
                            "validation_timestamp": provider.connection_checked_at,
                            "successfully_validated_capabilities": "C2B confirmation and validation callbacks.",
                            "integration_status": "Callbacks registered; transaction ingestion not yet confirmed.",
                            "next_steps": "Wait for an authenticated C2B confirmation and verify that it is recorded.",
                        },
                    )
            session.commit()
            session.refresh(provider)
            return self._public(provider, tenant_id)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def verify_callback_token(
        self,
        tenant_id: str,
        organization_id: str,
        integration_id: str,
        supplied_token: str | None,
    ) -> bool | None:
        if (
            not tenant_id
            or not organization_id
            or not integration_id
        ):
            return False
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).one_or_none()
            if integration is None:
                return False
            provider = session.query(PaymentProvider).filter_by(
                id=integration.provider_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_type="mpesa",
            ).one_or_none()
            health = provider.health_details if provider is not None else {}
            if not isinstance(health, dict) or health.get("callback_auth_mode") != "token":
                return None
            if (
                not isinstance(supplied_token, str)
                or not supplied_token
                or len(supplied_token) > 256
            ):
                return False
            secret_record = (
                (provider.credentials or {}).get("callback_secret")
                if provider is not None
                else None
            )
            if not isinstance(secret_record, dict):
                return False
            expected_token = self._decrypt(
                provider.id,
                "callback_secret",
                secret_record,
            )
            return hmac.compare_digest(supplied_token, expected_token)
        finally:
            session.close()

    def mark_callback_received_for_tenant(
        self,
        tenant_id: str,
        shortcode: object,
        environment: str | None = None,
        *,
        organization_id: str | None = None,
        verified_new_integration_id: str | None = None,
    ) -> bool:
        normalized_shortcode = str(shortcode or "").strip()
        if not tenant_id or not normalized_shortcode or not organization_id:
            return False
        session = self.session_factory()
        try:
            providers = (
                session.query(PaymentProvider)
                .filter(
                    PaymentProvider.tenant_id == tenant_id,
                    PaymentProvider.organization_id == organization_id,
                    PaymentProvider.provider_type == "mpesa",
                    PaymentProvider.status == "active",
                )
                .with_for_update()
                .all()
            )
            matching = [
                provider
                for provider in providers
                if str((provider.account_configuration or {}).get("shortcode") or "") == normalized_shortcode
                and (
                    environment is None
                    or str((provider.api_configuration or {}).get("environment") or "sandbox")
                    == environment
                )
            ]
            if not matching:
                return False
            now = datetime.now(UTC)
            updated = False
            for provider in matching:
                health = dict(provider.health_details or {})
                if health.get("callback_status") == "received" and not (
                    verified_new_integration_id and environment == "production" and health.get("degraded_since")
                ):
                    continue
                degraded_since = health.get("degraded_since")
                if isinstance(degraded_since, str):
                    try:
                        degraded_at = datetime.fromisoformat(degraded_since.replace("Z", "+00:00"))
                    except ValueError:
                        degraded_at = None
                    if degraded_at is not None:
                        if degraded_at.tzinfo is None:
                            degraded_at = degraded_at.replace(tzinfo=UTC)
                        integration = (
                            session.query(MpesaIntegration)
                            .filter_by(
                                tenant_id=tenant_id,
                                organization_id=organization_id,
                                provider_id=provider.id,
                            )
                            .one_or_none()
                        )
                        organization = (
                            session.query(Organization)
                            .filter_by(
                                id=organization_id,
                                tenant_id=tenant_id,
                            )
                            .one_or_none()
                        )
                        if integration is not None and integration.created_by and organization is not None:
                            duration_seconds = max(0, int((now - degraded_at).total_seconds()))
                            if duration_seconds < 60:
                                duration = "under one minute"
                            elif duration_seconds < 3600:
                                duration = f"{duration_seconds // 60} minutes"
                            else:
                                hours, minutes = divmod(duration_seconds // 60, 60)
                                hour_label = "hour" if hours == 1 else "hours"
                                duration = (
                                    f"{hours} {hour_label}"
                                    if minutes == 0
                                    else f"{hours} {hour_label} {minutes} minutes"
                                )
                            incident_reference = (
                                f"{provider.id}:degraded:{degraded_at.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"
                            )
                            if (
                                environment == integration.environment == "production"
                                and verified_new_integration_id == integration.id
                                and integration.shortcode == normalized_shortcode
                            ):
                                from pesaguard_backend_pipeline.communications.whatsapp_alerts import queue_reconciliation_alerts

                                queue_reconciliation_alerts(
                                    session, tenant_id=tenant_id, organization_id=organization_id,
                                    event_id=incident_reference, kind="mpesa_recovered",
                                )
                            _queue_integration_catalog_email(
                                session,
                                tenant_id=tenant_id,
                                actor_id=integration.created_by,
                                organization_name=organization.name,
                                key="mpesa_connection_recovered",
                                event_id=incident_reference,
                                event_timestamp=now,
                                details={
                                    "integration_reference": provider.id,
                                    "incident_reference": incident_reference,
                                    "recovery_timestamp": now,
                                    "duration_of_incident": duration,
                                    "recovered_components": ("Daraja C2B callback connectivity."),
                                    "current_health_status": ("Healthy; an authenticated callback was received."),
                                    "follow_up_guidance": (
                                        "Continue monitoring callback delivery and run a test transaction."
                                    ),
                                },
                            )
                health.update({"callback_status": "received", "callback_received_at": now.isoformat()})
                health.pop("degraded_since", None)
                provider.health_details = health
                provider.health_status = "healthy"
                provider.updated_at = now
                updated = True
            if updated:
                session.commit()
            else:
                session.rollback()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @contextmanager
    def outbound_configuration(
        self,
        tenant_id: str,
        account_type: str | None = None,
        environment: str | None = None,
        *,
        organization_id: str | None = None,
        service_code: str | None = None,
    ) -> Iterator[dict[str, str]]:
        if not organization_id:
            raise LookupError("M-Pesa configuration not found")
        session = self.session_factory()
        try:
            provider = self._find(
                session, tenant_id, account_type, environment, organization_id
            )
            if provider is None:
                raise LookupError("M-Pesa configuration not found")
            credentials = dict(provider.credentials or {})
            if service_code not in {None, "C2B"}:
                raise MpesaConfigurationError(
                    "service_out_of_scope",
                    "PesaGuard does not initiate or control Daraja payment operations.",
                    409,
                )
            required_fields = _SECRET_FIELDS[:2]
            if not all(isinstance(credentials.get(field), dict) for field in required_fields):
                raise LookupError("M-Pesa credentials are not configured")
            result = {
                field: self._decrypt(provider.id, field, credentials[field])
                for field in required_fields
            }
            result["environment"] = str((provider.api_configuration or {}).get("environment") or "sandbox")
            result["shortcode"] = str((provider.account_configuration or {}).get("shortcode") or "")
        finally:
            session.close()
        try:
            yield result
        finally:
            result.clear()
