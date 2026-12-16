from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session, sessionmaker
from action_audit import ActionAuditRecord, persist_audit_event
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from models import PaymentProvider


class ProviderManagementService:
    """Manage tenant-scoped payment providers and their operational state."""

    _secret_keys = {
        "secret", "client_secret", "api_key", "access_token", "private_key", "password",
        "consumer_key", "consumer_secret", "passkey", "callback_secret",
        "callback_signing_secret", "signing_secret", "token",
    }
    _provider_statuses = {"active", "inactive", "disabled", "maintenance"}

    def __init__(self, session_factory: sessionmaker):
        self.session_factory = session_factory
        configured_key = os.getenv("PROVIDER_ENCRYPTION_KEY")
        if not configured_key and os.getenv("PESAGUARD_ENVIRONMENT", "development").lower() not in {"production", "prod"}:
            configured_key = os.getenv("JWT_SECRET_KEY")
        if not configured_key:
            raise RuntimeError("PROVIDER_ENCRYPTION_KEY must be configured")
        self._fernet = self._build_fernet(configured_key)
        previous_key = os.getenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS")
        self._previous_fernet = self._build_fernet(previous_key) if previous_key else None
        self._key_version = int(os.getenv("PROVIDER_ENCRYPTION_KEY_VERSION", "1"))
        self._aes_keys = {self._key_version: AESGCM(hashlib.sha256(configured_key.encode("utf-8")).digest())}
        self._previous_aes_key = None
        if previous_key:
            previous_version = int(os.getenv(
                "PROVIDER_ENCRYPTION_KEY_PREVIOUS_VERSION",
                str(max(0, self._key_version - 1)),
            ))
            self._previous_aes_key = AESGCM(hashlib.sha256(previous_key.encode("utf-8")).digest())
            if previous_version != self._key_version:
                self._aes_keys[previous_version] = self._previous_aes_key

    @staticmethod
    def _build_fernet(configured_key: str) -> Fernet:
        key = base64.urlsafe_b64encode(hashlib.sha256(configured_key.encode("utf-8")).digest())
        return Fernet(key)

    def _encrypt_value(self, value: Any) -> str:
        plaintext = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        iv = os.urandom(12)
        sealed = self._aes_keys[self._key_version].encrypt(iv, plaintext, b"provider-config:v2")
        ciphertext, auth_tag = sealed[:-16], sealed[-16:]
        encode = lambda item: base64.urlsafe_b64encode(item).decode("ascii").rstrip("=")
        return f"enc:v2:{self._key_version}:{encode(iv)}:{encode(auth_tag)}:{encode(ciphertext)}"

    def _decrypt_value(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if value.startswith("enc:v2:"):
            try:
                _, _, version_text, iv_text, tag_text, ciphertext_text = value.split(":")
                decode = lambda item: base64.urlsafe_b64decode(item + "=" * (-len(item) % 4))
                encrypted_iv = decode(iv_text)
                encrypted_tagged = decode(ciphertext_text) + decode(tag_text)
                ordered_keys = []
                preferred = self._aes_keys.get(int(version_text))
                if preferred is not None:
                    ordered_keys.append(preferred)
                ordered_keys.extend(aes for key_version, aes in self._aes_keys.items() if aes not in ordered_keys)
                if self._previous_aes_key is not None and self._previous_aes_key not in ordered_keys:
                    ordered_keys.append(self._previous_aes_key)
                for aes in ordered_keys:
                    try:
                        plaintext = aes.decrypt(encrypted_iv, encrypted_tagged, b"provider-config:v2")
                        return json.loads(plaintext)
                    except (InvalidTag, ValueError, TypeError, json.JSONDecodeError):
                        continue
                raise ValueError("Unable to decrypt provider configuration")
            except (KeyError, ValueError, TypeError, json.JSONDecodeError):
                raise ValueError("Unable to decrypt provider configuration")
        if not value.startswith("enc:v1:"):
            return value
        for cipher in (self._fernet, self._previous_fernet):
            if cipher is None:
                continue
            try:
                plaintext = cipher.decrypt(value[7:].encode("ascii"))
                return json.loads(plaintext)
            except (InvalidToken, ValueError, TypeError, json.JSONDecodeError):
                continue
        raise ValueError("Unable to decrypt provider configuration")

    def _protect_configuration(self, value: Any, protect_all: bool = False, parent_key: Optional[str] = None) -> Any:
        if isinstance(value, dict):
            return {
                key: self._protect_configuration(
                    item,
                    protect_all=protect_all or key.lower() in self._secret_keys,
                    parent_key=key,
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._protect_configuration(item, protect_all=protect_all, parent_key=parent_key) for item in value]
        return self._encrypt_value(value) if protect_all else value

    def _unprotect_configuration(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self._unprotect_configuration(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._unprotect_configuration(item) for item in value]
        return self._decrypt_value(value)

    @classmethod
    def _redact(cls, value: Any, key: Optional[str] = None) -> Any:
        if key and key.lower() in cls._secret_keys:
            return "********"
        if isinstance(value, dict):
            return {item_key: cls._redact(item_value, item_key) for item_key, item_value in value.items()}
        if isinstance(value, list):
            return [cls._redact(item) for item in value]
        return value

    def _credential_metadata(self, provider: PaymentProvider) -> Dict[str, Any]:
        credentials = self._unprotect_configuration(provider.credentials or {})
        if not isinstance(credentials, dict):
            credentials = {}
        consumer_key = str(credentials.get("consumer_key") or "")
        passkey = str(credentials.get("passkey") or "")
        callback_secret = str(
            credentials.get("callback_secret") or credentials.get("callback_signing_secret") or ""
        )
        return {
            "isConfigured": bool(credentials),
            "consumerKeyLast4": (
                consumer_key.rsplit("-", 1)[-1]
                if "-" in consumer_key and consumer_key.rsplit("-", 1)[-1]
                else consumer_key[-4:] if len(consumer_key) >= 4 else ""
            ),
            "passkeyConfigured": bool(passkey),
            "callbackSecretConfigured": bool(callback_secret),
        }

    def _serialize(self, provider: PaymentProvider) -> Dict[str, Any]:
        account_configuration = self._unprotect_configuration(provider.account_configuration or {})
        api_configuration = self._unprotect_configuration(provider.api_configuration or {})
        webhook_configuration = self._unprotect_configuration(provider.webhook_configuration or {})
        if not isinstance(account_configuration, dict):
            account_configuration = {}
        if not isinstance(api_configuration, dict):
            api_configuration = {}
        if not isinstance(webhook_configuration, dict):
            webhook_configuration = {}
        return {
            "id": provider.id,
            "tenant_id": provider.tenant_id,
            "name": provider.name,
            "provider_type": provider.provider_type,
            "status": provider.status,
            "credentials": self._credential_metadata(provider),
            "api_configuration": self._redact(api_configuration),
            "account_configuration": self._redact(account_configuration),
            "metadata": self._redact(provider.provider_metadata or {}),
            "supported_currencies": provider.supported_currencies or [],
            "capabilities": provider.capabilities or [],
            "webhook_configuration": {
                "isConfigured": bool(webhook_configuration),
            },
            "connection_status": provider.connection_status,
            "connection_checked_at": provider.connection_checked_at.isoformat() if provider.connection_checked_at else None,
            "health_status": provider.health_status,
            "health_details": provider.health_details or {},
            "created_at": provider.created_at.isoformat() if provider.created_at else None,
            "updated_at": provider.updated_at.isoformat() if provider.updated_at else None,
        }

    def register(
        self,
        tenant_id: str,
        name: str,
        provider_type: str = "payment",
        *,
        actor: Optional[str] = None,
        request_id: Optional[str] = None,
        **configuration: Any,
    ) -> Dict[str, Any]:
        if not str(tenant_id or "").strip():
            raise ValueError("Tenant ID is required")
        if not str(name or "").strip():
            raise ValueError("Provider name is required")
        session: Session = self.session_factory()
        try:
            provider_type = str(provider_type or "payment")
            organization_id = configuration.get("organization_id")
            if provider_type == "mpesa":
                raise ValueError(
                    "M-Pesa providers must be registered through the scoped configuration workflow"
                )
            provider = PaymentProvider(
                id=f"provider_{uuid.uuid4().hex[:12]}",
                tenant_id=str(tenant_id),
                organization_id=organization_id if provider_type == "mpesa" else None,
                name=str(name).strip(),
                provider_type=provider_type,
                status=str(configuration.get("status") or "active"),
                credentials=self._protect_configuration(dict(configuration.get("credentials") or {}), protect_all=True),
                api_configuration=self._protect_configuration(dict(configuration.get("api_configuration") or {})),
                account_configuration=self._protect_configuration(dict(configuration.get("account_configuration") or {})),
                provider_metadata=dict(configuration.get("metadata") or {}),
                supported_currencies=list(configuration.get("supported_currencies") or []),
                capabilities=list(configuration.get("capabilities") or []),
                webhook_configuration=self._protect_configuration(dict(configuration.get("webhook_configuration") or {})),
            )
            if provider.status not in self._provider_statuses:
                raise ValueError("Unsupported provider status")
            session.add(provider)
            session.flush()
            if actor:
                persist_audit_event(
                    session,
                    ActionAuditRecord(
                        tenant_id=str(tenant_id),
                        actor=actor,
                        actor_type="user",
                        action="provider.created",
                        category="operations",
                        outcome="success",
                        severity="info",
                        resource_type="payment_provider",
                        resource_id=provider.id,
                        request_id=request_id,
                        details={
                            "provider_type": provider.provider_type,
                            "credential_fields_configured": sorted(
                                str(key) for key in (configuration.get("credentials") or {}).keys()
                            ),
                        },
                    ),
                )
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @staticmethod
    def _scoped_provider_query(
        session: Session,
        tenant_id: str,
        organization_id: str | None,
    ):
        query = session.query(PaymentProvider).filter(
            PaymentProvider.tenant_id == str(tenant_id)
        )
        if organization_id:
            return query.filter(or_(
                PaymentProvider.provider_type != "mpesa",
                PaymentProvider.organization_id == organization_id,
            ))
        return query.filter(PaymentProvider.provider_type != "mpesa")

    def list(
        self, tenant_id: str, *, organization_id: str | None = None
    ) -> list[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return []
        session: Session = self.session_factory()
        try:
            providers = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).order_by(PaymentProvider.name).all()
            return [self._serialize(provider) for provider in providers]
        finally:
            session.close()

    def list_health_summaries(
        self,
        tenant_id: str,
        *,
        organization_id: str | None = None,
        page: int = 1,
        per_page: int = 25,
    ) -> Dict[str, Any]:
        if not str(tenant_id or "").strip():
            return {"items": [], "page": page, "per_page": per_page, "total": 0}
        if page < 1 or not 1 <= per_page <= 100:
            raise ValueError("provider health pagination is invalid")
        session: Session = self.session_factory()
        try:
            query = self._scoped_provider_query(
                session, tenant_id, organization_id
            )
            total = query.count()
            providers = query.with_entities(
                PaymentProvider.id,
                PaymentProvider.name,
                PaymentProvider.provider_type,
                PaymentProvider.status,
                PaymentProvider.connection_status,
                PaymentProvider.connection_checked_at,
                PaymentProvider.health_status,
            ).order_by(
                PaymentProvider.name,
                PaymentProvider.id,
            ).offset((page - 1) * per_page).limit(per_page).all()

            def utc_timestamp(value: datetime | None) -> str | None:
                if value is None:
                    return None
                if value.tzinfo is None:
                    value = value.replace(tzinfo=timezone.utc)
                return value.astimezone(timezone.utc).isoformat()

            return {
                "items": [
                    {
                        "id": provider.id,
                        "name": provider.name,
                        "provider_type": provider.provider_type,
                        "status": provider.status,
                        "connection_status": provider.connection_status,
                        "status_recorded_at": utc_timestamp(provider.connection_checked_at),
                        "health_status": provider.health_status,
                    }
                    for provider in providers
                ],
                "page": page,
                "per_page": per_page,
                "total": total,
            }
        finally:
            session.close()

    def get(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        organization_id: str | None = None,
    ) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).filter(PaymentProvider.id == provider_id).first()
            return self._serialize(provider) if provider else None
        finally:
            session.close()

    def update(
        self,
        tenant_id: str,
        provider_id: str,
        patch: Dict[str, Any],
        *,
        actor: Optional[str] = None,
        request_id: Optional[str] = None,
        organization_id: str | None = None,
    ) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        allowed = {"name", "provider_type", "status", "credentials", "api_configuration", "account_configuration", "metadata", "supported_currencies", "capabilities", "webhook_configuration"}
        session: Session = self.session_factory()
        try:
            provider = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).filter(PaymentProvider.id == provider_id).first()
            if provider is None:
                return None
            if (
                "provider_type" in patch
                and str(patch["provider_type"]).casefold() == "mpesa"
                and provider.provider_type != "mpesa"
            ):
                raise ValueError(
                    "M-Pesa providers must be registered through the scoped configuration workflow"
                )
            for key in allowed.intersection(patch):
                value = patch[key]
                if key == "metadata":
                    value = dict(value or {})
                    setattr(provider, "provider_metadata", value)
                    continue
                if key in {"credentials", "api_configuration", "account_configuration", "webhook_configuration"}:
                    if key == "credentials" and value:
                        existing = self._unprotect_configuration(provider.credentials or {})
                        if isinstance(existing, dict):
                            merged = dict(existing)
                            merged.update(dict(value))
                            value = merged
                    value = self._protect_configuration(
                        dict(value or {}),
                        protect_all=key == "credentials",
                    )
                elif key in {"supported_currencies", "capabilities"}:
                    value = list(value or [])
                setattr(provider, key, value)
            provider.updated_at = datetime.now(timezone.utc)
            if actor:
                persist_audit_event(
                    session,
                    ActionAuditRecord(
                        tenant_id=str(tenant_id),
                        actor=actor,
                        actor_type="user",
                        action="provider.configuration.updated",
                        category="operations",
                        outcome="success",
                        severity="info",
                        resource_type="payment_provider",
                        resource_id=provider.id,
                        request_id=request_id,
                        details={
                            "updated_fields": sorted(str(key) for key in patch.keys()),
                        },
                    ),
                )
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_decrypted_configuration(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        organization_id: str | None = None,
    ) -> Optional[Dict[str, Any]]:
        """Return decrypted provider configuration for a single outbound operation."""
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).filter(PaymentProvider.id == provider_id).first()
            if provider is None:
                return None
            return {
                "credentials": self._unprotect_configuration(provider.credentials or {}),
                "api_configuration": self._unprotect_configuration(provider.api_configuration or {}),
                "account_configuration": self._unprotect_configuration(provider.account_configuration or {}),
                "webhook_configuration": self._unprotect_configuration(provider.webhook_configuration or {}),
            }
        finally:
            session.close()

    @contextmanager
    def outbound_configuration(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        organization_id: str | None = None,
    ):
        """Expose decrypted configuration only for the duration of a provider call."""
        configuration = self.get_decrypted_configuration(
            tenant_id, provider_id, organization_id=organization_id
        )
        if configuration is None:
            raise LookupError("Provider not found")
        try:
            yield configuration
        finally:
            configuration.clear()

    def execute_outbound(
        self,
        tenant_id: str,
        provider_id: str,
        operation: Callable[[Dict[str, Any]], Any],
        *,
        organization_id: str | None = None,
    ) -> Any:
        """Run a provider operation with decrypted configuration scoped to its callback."""
        with self.outbound_configuration(
            tenant_id, provider_id, organization_id=organization_id
        ) as configuration:
            return operation(configuration)

    def rotate_provider_configuration(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        organization_id: str | None = None,
    ) -> bool:
        """Re-encrypt one provider using the current key after a key rotation."""
        if not str(tenant_id or "").strip():
            return False
        session: Session = self.session_factory()
        try:
            provider = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).filter(PaymentProvider.id == provider_id).first()
            if provider is None:
                return False
            credentials = self._unprotect_configuration(provider.credentials or {})
            api_configuration = self._unprotect_configuration(provider.api_configuration or {})
            account_configuration = self._unprotect_configuration(provider.account_configuration or {})
            webhook_configuration = self._unprotect_configuration(provider.webhook_configuration or {})
            provider.credentials = self._protect_configuration(credentials, protect_all=True)
            provider.api_configuration = self._protect_configuration(api_configuration)
            provider.account_configuration = self._protect_configuration(account_configuration)
            provider.webhook_configuration = self._protect_configuration(webhook_configuration)
            provider.updated_at = datetime.now(timezone.utc)
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_connection(
        self,
        tenant_id: str,
        provider_id: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
        *,
        organization_id: str | None = None,
    ) -> Optional[Dict[str, Any]]:
        return self._update_operational(
            tenant_id, provider_id, organization_id=organization_id,
            connection_status=status, health_details=details or {},
        )

    def update_health(
        self,
        tenant_id: str,
        provider_id: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
        *,
        organization_id: str | None = None,
    ) -> Optional[Dict[str, Any]]:
        return self._update_operational(
            tenant_id, provider_id, organization_id=organization_id,
            health_status=status, health_details=details or {},
        )

    def _update_operational(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        organization_id: str | None = None,
        **values: Any,
    ) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = self._scoped_provider_query(
                session, tenant_id, organization_id
            ).filter(PaymentProvider.id == provider_id).first()
            if provider is None:
                return None
            for key, value in values.items():
                setattr(provider, key, value)
            now = datetime.now(timezone.utc)
            provider.connection_checked_at = now
            provider.updated_at = now
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()