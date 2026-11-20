from __future__ import annotations

import base64
import json
import os
import re
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Iterator
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session, sessionmaker

from action_audit import ActionAuditRecord, persist_audit_event
from models import PaymentProvider


_SECRET_FIELDS = ("consumer_key", "consumer_secret", "passkey", "callback_secret")
_PROVIDER_ID = re.compile(r"^provider_[0-9a-f]{12}$")


class MpesaConfigurationError(Exception):
    """A safe, user-presentable M-Pesa configuration failure."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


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
            f"pesaguard:mpesa:{provider_id}:{field}".encode("utf-8"),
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
                f"pesaguard:mpesa:{provider_id}:{field}".encode("utf-8"),
            )
            return plaintext.decode("utf-8")
        except (KeyError, ValueError, TypeError, InvalidTag, UnicodeDecodeError):
            raise MpesaConfigurationError(
                "credential_decryption_failed",
                "Saved M-Pesa credentials could not be decrypted.",
                503,
            ) from None

    @staticmethod
    def _find(session: Session, tenant_id: str) -> PaymentProvider | None:
        return (
            session.query(PaymentProvider)
            .filter(
                PaymentProvider.tenant_id == tenant_id,
                PaymentProvider.provider_type == "mpesa",
            )
            .order_by(PaymentProvider.updated_at.desc(), PaymentProvider.id.desc())
            .first()
        )

    @staticmethod
    def _callback_urls(provider_id: str) -> dict[str, str]:
        base_url = os.getenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke").rstrip("/")
        if not base_url.startswith("https://"):
            raise MpesaConfigurationError(
                "callback_url_not_configured",
                "The public API callback URL must use HTTPS.",
                503,
            )
        root = f"{base_url}/api/v1/webhooks/mpesa/{provider_id}"
        return {
            "stk": f"{root}/stk",
            "c2bConfirmation": f"{root}/confirmation",
            "c2bValidation": f"{root}/validation",
        }

    def _public(self, provider: PaymentProvider | None, tenant_id: str) -> dict[str, Any]:
        if provider is None:
            return {
                "id": "",
                "isConfigured": False,
                "environment": "sandbox",
                "accountType": "PAYBILL",
                "shortcode": "",
                "shortcodeMasked": "",
                "consumerKeyLast4": "",
                "credentialsConfigured": {
                    "consumerKey": False,
                    "consumerSecret": False,
                    "passkey": False,
                },
                "callbackUrls": {},
                "callbackStatus": "not_registered",
                "status": "not_configured",
                "draftSaved": False,
            }
        account = provider.account_configuration or {}
        api = provider.api_configuration or {}
        credentials = provider.credentials or {}
        configured = all(isinstance(credentials.get(field), dict) for field in _SECRET_FIELDS[:3])
        shortcode = str(account.get("shortcode") or "")
        callback_status = str((provider.health_details or {}).get("callback_status") or "not_registered")
        status = "live_verified" if callback_status == "received" else "pending_callback" if configured else "not_configured"
        last4 = str((provider.provider_metadata or {}).get("consumer_key_last4") or "")
        return {
            "id": provider.id,
            "isConfigured": configured,
            "environment": api.get("environment", "sandbox"),
            "accountType": account.get("account_type", "PAYBILL"),
            "shortcode": shortcode,
            "shortcodeMasked": f"••••{shortcode[-2:]}" if shortcode else "",
            "consumerKeyLast4": last4,
            "credentialsConfigured": {
                "consumerKey": isinstance(credentials.get("consumer_key"), dict),
                "consumerSecret": isinstance(credentials.get("consumer_secret"), dict),
                "passkey": isinstance(credentials.get("passkey"), dict),
                "callbackSecret": isinstance(credentials.get("callback_secret"), dict),
            },
            "callbackUrls": self._callback_urls(provider.id),
            "callbackStatus": callback_status,
            "status": status,
            "draftSaved": bool((provider.provider_metadata or {}).get("mpesa_draft")),
        }

    def get(self, tenant_id: str) -> dict[str, Any]:
        session = self.session_factory()
        try:
            return self._public(self._find(session, tenant_id), tenant_id)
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
    ) -> dict[str, Any]:
        session = self.session_factory()
        try:
            provider = self._find(session, tenant_id)
            if provider is None:
                provider = PaymentProvider(
                    id=f"provider_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    name="M-Pesa",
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
            ):
                if field in payload:
                    account[column] = payload[field]
            if payload.get("account_type") == "BUY_GOODS" and payload.get("shortcode"):
                account["till_number"] = payload["shortcode"]
            elif payload.get("account_type") == "PAYBILL" and payload.get("shortcode"):
                account["paybill"] = payload["shortcode"]
            if "environment" in payload:
                api["environment"] = payload["environment"]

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
            provider.webhook_configuration = self._callback_urls(provider.id)
            provider.status = "inactive"
            provider.connection_status = "unknown"
            provider.health_status = "unknown"
            provider.health_details = {"callback_status": "not_registered"}
            provider.updated_at = datetime.now(timezone.utc)
            self._audit(
                session,
                tenant_id,
                actor_id,
                "configuration.updated" if metadata else "configuration.created",
                provider,
                request_id,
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
        environment: str | None = None,
    ) -> dict[str, Any]:
        session = self.session_factory()
        try:
            provider = self._find(session, tenant_id)
            if provider is None:
                raise MpesaConfigurationError(
                    "configuration_not_found",
                    "Save the M-Pesa configuration before testing the connection.",
                    404,
                )
            credentials = dict(provider.credentials or {})
            snapshot = {field: credentials.get(field) for field in _SECRET_FIELDS}
            environment = (
                environment.strip().lower()
                if isinstance(environment, str) and environment.strip()
                else str((provider.api_configuration or {}).get("environment") or "")
            )
            account = dict(provider.account_configuration or {})
            if (
                environment not in {"sandbox", "production"}
                or not re.fullmatch(r"[0-9]{5,7}", str(account.get("shortcode") or ""))
                or not all(isinstance(snapshot[field], dict) for field in _SECRET_FIELDS[:3])
            ):
                raise MpesaConfigurationError(
                    "configuration_incomplete",
                    "Complete the shortcode, environment, Consumer Key, Consumer Secret and Passkey before testing.",
                )
            provider_id = provider.id
            shortcode = str(account["shortcode"])
            callback_urls = self._callback_urls(provider_id)
            values = {
                field: self._decrypt(provider_id, field, snapshot[field])
                for field in _SECRET_FIELDS[:3]
            }
        finally:
            session.close()

        host = "sandbox.safaricom.co.ke" if environment == "sandbox" else "api.safaricom.co.ke"
        token_url = f"https://{host}/oauth/v1/generate?grant_type=client_credentials"
        authorization = base64.b64encode(
            f"{values['consumer_key']}:{values['consumer_secret']}".encode("utf-8")
        ).decode("ascii")
        try:
            token_request = Request(token_url, headers={"Authorization": f"Basic {authorization}"})
            token_payload = json.loads(self.request_url(token_request, 10).decode("utf-8"))
            access_token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
            if not isinstance(access_token, str) or not access_token:
                raise ValueError("invalid token response")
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
                raise ValueError("callback registration rejected")
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError):
            raise MpesaConfigurationError(
                "daraja_connection_failed",
                "Daraja could not verify the credentials or register the callback URLs. Check the environment and credentials, then retry.",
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
            provider.status = "active"
            provider.connection_status = "connected"
            provider.connection_checked_at = datetime.now(timezone.utc)
            api_configuration = dict(provider.api_configuration or {})
            api_configuration["environment"] = environment
            provider.api_configuration = api_configuration
            provider.health_status = "degraded"
            provider.health_details = {
                "check": "daraja_callback_registration",
                "environment": environment,
                "callback_status": "registered",
                "checked_at": provider.connection_checked_at.isoformat(),
            }
            provider.updated_at = provider.connection_checked_at
            self._audit(session, tenant_id, actor_id, "configuration.updated", provider, request_id)
            session.commit()
            session.refresh(provider)
            return self._public(provider, tenant_id)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def mark_callback_received(self, provider_id: str, shortcode: object) -> bool:
        if not _PROVIDER_ID.fullmatch(provider_id):
            return False
        normalized_shortcode = str(shortcode or "").strip()
        session = self.session_factory()
        try:
            provider = (
                session.query(PaymentProvider)
                .filter(
                    PaymentProvider.id == provider_id,
                    PaymentProvider.provider_type == "mpesa",
                    PaymentProvider.status == "active",
                )
                .with_for_update()
                .first()
            )
            if provider is None or str((provider.account_configuration or {}).get("shortcode") or "") != normalized_shortcode:
                return False
            health = dict(provider.health_details or {})
            if health.get("callback_status") == "received":
                return True
            now = datetime.now(timezone.utc)
            health.update({"callback_status": "received", "callback_received_at": now.isoformat()})
            provider.health_details = health
            provider.health_status = "healthy"
            provider.updated_at = now
            self._audit(
                session,
                provider.tenant_id,
                "daraja_callback",
                "configuration.updated",
                provider,
                None,
            )
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @contextmanager
    def outbound_configuration(self, tenant_id: str) -> Iterator[dict[str, str]]:
        session = self.session_factory()
        try:
            provider = self._find(session, tenant_id)
            if provider is None:
                raise LookupError("M-Pesa configuration not found")
            credentials = dict(provider.credentials or {})
            if not all(isinstance(credentials.get(field), dict) for field in _SECRET_FIELDS[:3]):
                raise LookupError("M-Pesa credentials are not configured")
            result = {
                field: self._decrypt(provider.id, field, credentials[field])
                for field in _SECRET_FIELDS[:3]
            }
            result["environment"] = str((provider.api_configuration or {}).get("environment") or "sandbox")
            result["shortcode"] = str((provider.account_configuration or {}).get("shortcode") or "")
        finally:
            session.close()
        try:
            yield result
        finally:
            result.clear()
