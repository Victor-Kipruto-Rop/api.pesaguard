from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from sqlalchemy.orm import Session, sessionmaker
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet, InvalidToken

from models import PaymentProvider, ProviderShortcodeRoute
from action_audit import ActionAuditRecord, persist_audit_event


class ProviderShortcodeConflict(ValueError):
    """Raised when a Daraja shortcode is already routed to another provider."""


class ProviderManagementService:
    """Manage tenant-scoped payment providers and their operational state."""

    _secret_keys = {
        "secret", "client_secret", "api_key", "access_token", "private_key", "password",
        "consumer_key", "consumer_secret", "token", "bank_account_number", "iban",
        "shortcode", "business_identifier_name",
    }
    _provider_statuses = {"active", "inactive", "disabled", "maintenance"}
    _provider_aad = b"pesaguard:provider-configuration:enc:v2"
    _aes_gcm_nonce_length = 12

    def __init__(self, session_factory: sessionmaker):
        self.session_factory = session_factory
        configured_key = os.getenv("PROVIDER_ENCRYPTION_KEY")
        if not configured_key and os.getenv("PESAGUARD_ENVIRONMENT", "development").lower() not in {"production", "prod"}:
            configured_key = os.getenv("JWT_SECRET_KEY")
        if not configured_key:
            raise RuntimeError("PROVIDER_ENCRYPTION_KEY must be configured")
        self._fernet = self._build_fernet(configured_key)
        self._aes_gcm = self._build_aes_gcm(configured_key)
        previous_key = os.getenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS")
        self._previous_fernet = self._build_fernet(previous_key) if previous_key else None
        self._previous_aes_gcm = self._build_aes_gcm(previous_key) if previous_key else None

    @staticmethod
    def _build_fernet(configured_key: str) -> Fernet:
        key = base64.urlsafe_b64encode(hashlib.sha256(configured_key.encode("utf-8")).digest())
        return Fernet(key)

    @staticmethod
    def _build_aes_gcm(configured_key: str) -> AESGCM:
        return AESGCM(hashlib.sha256(configured_key.encode("utf-8")).digest())

    def _encrypt_value(self, value: Any) -> str:
        plaintext = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        nonce = os.urandom(self._aes_gcm_nonce_length)
        ciphertext = self._aes_gcm.encrypt(nonce, plaintext, self._provider_aad)
        envelope = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return "enc:v2:" + envelope

    def _decrypt_value(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if value.startswith("enc:v2:"):
            try:
                envelope = base64.urlsafe_b64decode(value[7:].encode("ascii"))
                if len(envelope) < self._aes_gcm_nonce_length + 16:
                    raise ValueError("Invalid AES-GCM envelope")
                nonce = envelope[:self._aes_gcm_nonce_length]
                ciphertext = envelope[self._aes_gcm_nonce_length:]
                for cipher in (self._aes_gcm, self._previous_aes_gcm):
                    if cipher is None:
                        continue
                    try:
                        plaintext = cipher.decrypt(nonce, ciphertext, self._provider_aad)
                        return json.loads(plaintext)
                    except (InvalidTag, ValueError, TypeError, json.JSONDecodeError):
                        continue
            except (UnicodeEncodeError, ValueError):
                pass
        elif value.startswith("enc:v1:"):
            ciphertext = value[7:].encode("ascii")
            for cipher in (self._fernet, self._previous_fernet):
                if cipher is None:
                    continue
                try:
                    plaintext = cipher.decrypt(ciphertext)
                    return json.loads(plaintext)
                except (InvalidToken, ValueError, TypeError, json.JSONDecodeError):
                    continue
        else:
            return value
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

    @classmethod
    def _serialize(cls, provider: PaymentProvider) -> Dict[str, Any]:
        return {
            "id": provider.id,
            "tenant_id": provider.tenant_id,
            "name": provider.name,
            "provider_type": provider.provider_type,
            "status": provider.status,
            "credentials": cls._redact(provider.credentials or {}),
            "api_configuration": cls._redact(provider.api_configuration or {}),
            "account_configuration": cls._redact(provider.account_configuration or {}),
            "metadata": cls._redact(provider.provider_metadata or {}),
            "supported_currencies": provider.supported_currencies or [],
            "capabilities": provider.capabilities or [],
            "webhook_configuration": cls._redact(provider.webhook_configuration or {}),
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
        actor_id: Optional[str] = None,
        **configuration: Any,
    ) -> Dict[str, Any]:
        if not str(tenant_id or "").strip():
            raise ValueError("Tenant ID is required")
        if not str(name or "").strip():
            raise ValueError("Provider name is required")
        session: Session = self.session_factory()
        try:
            account_configuration = dict(configuration.get("account_configuration") or {})
            provider = PaymentProvider(
                id=f"provider_{uuid.uuid4().hex[:12]}",
                tenant_id=str(tenant_id),
                name=str(name).strip(),
                provider_type=str(provider_type or "payment"),
                status=str(configuration.get("status") or "inactive"),
                credentials=self._protect_configuration(dict(configuration.get("credentials") or {}), protect_all=True),
                api_configuration=self._protect_configuration(dict(configuration.get("api_configuration") or {})),
                account_configuration=self._protect_configuration(account_configuration),
                provider_metadata=dict(configuration.get("metadata") or {}),
                supported_currencies=list(configuration.get("supported_currencies") or []),
                capabilities=list(configuration.get("capabilities") or []),
                webhook_configuration=self._protect_configuration(dict(configuration.get("webhook_configuration") or {})),
            )
            if provider.status not in self._provider_statuses:
                raise ValueError("Unsupported provider status")
            if provider.status == "active":
                raise ValueError("A provider must pass a live verification check before activation")
            session.add(provider)
            shortcode = account_configuration.get("shortcode")
            if provider.provider_type in {"mpesa", "safaricom-api"} and shortcode:
                normalized_shortcode = str(shortcode).strip()
                if (
                    not normalized_shortcode.isascii()
                    or not normalized_shortcode.isdigit()
                    or len(normalized_shortcode) not in {5, 6, 7}
                ):
                    raise ValueError("Invalid business shortcode")
                existing_route = session.query(ProviderShortcodeRoute).filter_by(
                    shortcode=normalized_shortcode,
                ).first()
                if existing_route is not None:
                    raise ProviderShortcodeConflict("This shortcode is already reserved.")
                session.add(ProviderShortcodeRoute(
                    id=f"psr_{uuid.uuid4().hex[:24]}",
                    shortcode=normalized_shortcode,
                    tenant_id=str(tenant_id),
                    provider_id=provider.id,
                    enabled=False,
                ))
            if actor_id:
                persist_audit_event(session, ActionAuditRecord(
                    tenant_id=str(tenant_id),
                    actor=str(actor_id),
                    actor_id=str(actor_id),
                    actor_type="user",
                    action="provider.registered",
                    category="configuration",
                    outcome="success",
                    resource_type="payment_provider",
                    resource_id=provider.id,
                    idempotency_key=f"provider-registered:{provider.id}:{uuid.uuid4().hex}",
                    details={
                        "provider_type": provider.provider_type,
                        "credential_fields": sorted((configuration.get("credentials") or {}).keys()),
                    },
                ))
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list(self, tenant_id: str) -> list[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return []
        session: Session = self.session_factory()
        try:
            providers = session.query(PaymentProvider).filter_by(tenant_id=str(tenant_id)).order_by(PaymentProvider.name).all()
            return [self._serialize(provider) for provider in providers]
        finally:
            session.close()

    def get(self, tenant_id: str, provider_id: str) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(id=provider_id, tenant_id=str(tenant_id)).first()
            return self._serialize(provider) if provider else None
        finally:
            session.close()

    def update(
        self,
        tenant_id: str,
        provider_id: str,
        patch: Dict[str, Any],
        *,
        actor_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        allowed = {"name", "provider_type", "status", "credentials", "api_configuration", "account_configuration", "metadata", "supported_currencies", "capabilities", "webhook_configuration"}
        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(id=provider_id, tenant_id=str(tenant_id)).first()
            if provider is None:
                return None
            if patch.get("status") == "active":
                raise ValueError("A provider must pass a live verification check before activation")
            for key in allowed.intersection(patch):
                value = patch[key]
                if key == "metadata":
                    value = dict(value or {})
                    setattr(provider, "provider_metadata", value)
                    continue
                if key in {"credentials", "api_configuration", "account_configuration", "webhook_configuration"}:
                    if key == "api_configuration":
                        existing_configuration = self._unprotect_configuration(
                            provider.api_configuration or {},
                        )
                        value = {**existing_configuration, **dict(value or {})}
                    value = self._protect_configuration(
                        dict(value or {}),
                        protect_all=key == "credentials",
                    )
                elif key in {"supported_currencies", "capabilities"}:
                    value = list(value or [])
                setattr(provider, key, value)
            configuration_changed = any(
                key in patch
                for key in {"credentials", "api_configuration", "account_configuration", "webhook_configuration"}
            )
            if configuration_changed:
                previous_route = session.query(ProviderShortcodeRoute).filter_by(
                    provider_id=provider.id,
                ).first()
                next_account_configuration = self._unprotect_configuration(
                    provider.account_configuration or {},
                )
                next_shortcode = next_account_configuration.get("shortcode")
                if provider.provider_type in {"mpesa", "safaricom-api"} and next_shortcode:
                    normalized_shortcode = str(next_shortcode).strip()
                    if (
                        not normalized_shortcode.isascii()
                        or not normalized_shortcode.isdigit()
                        or len(normalized_shortcode) not in {5, 6, 7}
                    ):
                        raise ValueError("Invalid business shortcode")
                    if previous_route and previous_route.shortcode != normalized_shortcode:
                        session.delete(previous_route)
                        previous_route = None
                    route = session.query(ProviderShortcodeRoute).filter_by(
                        shortcode=normalized_shortcode,
                    ).first()
                    if route is not None and route.provider_id != provider.id:
                        raise ProviderShortcodeConflict("This shortcode is already reserved.")
                    if route is None:
                        session.add(ProviderShortcodeRoute(
                            id=f"psr_{uuid.uuid4().hex[:24]}",
                            shortcode=normalized_shortcode,
                            tenant_id=str(tenant_id),
                            provider_id=provider.id,
                            enabled=False,
                        ))
                    elif route.enabled:
                        route.enabled = False
                elif previous_route:
                    session.delete(previous_route)
                provider.status = "inactive"
                provider.connection_status = "unknown"
                provider.health_status = "unknown"
                provider.health_details = {
                    "reason_code": "configuration_changed_recheck_required",
                }
                provider.connection_checked_at = None
            provider.updated_at = datetime.now(timezone.utc)
            configured_fields = sorted({
                key for key in patch
                if key in {"credentials", "api_configuration", "account_configuration", "webhook_configuration"}
            })
            if actor_id and configured_fields:
                persist_audit_event(session, ActionAuditRecord(
                    tenant_id=str(tenant_id),
                    actor=str(actor_id),
                    actor_id=str(actor_id),
                    actor_type="user",
                    action="provider.configuration_updated",
                    category="configuration",
                    outcome="success",
                    resource_type="payment_provider",
                    resource_id=provider.id,
                    idempotency_key=f"provider-configured:{provider.id}:{uuid.uuid4().hex}",
                    details={
                        "provider_type": provider.provider_type,
                        "updated_fields": configured_fields,
                        "credential_fields": sorted((patch.get("credentials") or {}).keys()),
                    },
                ))
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_decrypted_configuration(self, tenant_id: str, provider_id: str) -> Optional[Dict[str, Any]]:
        """Return decrypted provider configuration for a single outbound operation."""
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(id=provider_id, tenant_id=str(tenant_id)).first()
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
    def outbound_configuration(self, tenant_id: str, provider_id: str):
        """Expose decrypted configuration only for the duration of a provider call."""
        configuration = self.get_decrypted_configuration(tenant_id, provider_id)
        if configuration is None:
            raise LookupError("Provider not found")
        try:
            yield configuration
        finally:
            configuration.clear()

    def execute_outbound(self, tenant_id: str, provider_id: str, operation: Callable[[Dict[str, Any]], Any]) -> Any:
        """Run a provider operation with decrypted configuration scoped to its callback."""
        with self.outbound_configuration(tenant_id, provider_id) as configuration:
            return operation(configuration)

    def rotate_provider_configuration(self, tenant_id: str, provider_id: str) -> bool:
        """Re-encrypt one provider using the current key after a key rotation."""
        if not str(tenant_id or "").strip():
            return False
        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(id=provider_id, tenant_id=str(tenant_id)).first()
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
        health_status: Optional[str] = None,
        actor_id: Optional[str] = None,
        audit_action: str = "provider.connection_status_updated",
        outcome: str = "success",
        verified_check: bool = False,
    ) -> Optional[Dict[str, Any]]:
        if status == "connected" and not verified_check:
            raise ValueError("A provider can only be connected by a verified check")
        updates: Dict[str, Any] = {
            "connection_status": status,
            "health_details": details or {},
        }
        if health_status is not None:
            updates["health_status"] = health_status
        if status != "connected":
            updates["status"] = "inactive"
            if health_status is None:
                updates["health_status"] = "degraded" if status == "disconnected" else "unhealthy"
        return self._update_operational(
            tenant_id,
            provider_id,
            actor_id=actor_id,
            audit_action=audit_action,
            outcome=outcome,
            **updates,
        )

    def activate_verified_mpesa(
        self,
        tenant_id: str,
        provider_id: str,
        shortcode: str,
        environment: str,
        *,
        actor_id: str,
    ) -> Dict[str, Any]:
        if environment not in {"sandbox", "production"}:
            raise ValueError("Unsupported Daraja environment")
        normalized_shortcode = str(shortcode or "").strip()
        if (
            not normalized_shortcode.isascii()
            or not normalized_shortcode.isdigit()
            or len(normalized_shortcode) not in {5, 6, 7}
        ):
            raise ValueError("Invalid business shortcode")
        if not str(tenant_id or "").strip():
            raise ValueError("Tenant ID is required")

        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(
                id=provider_id,
                tenant_id=str(tenant_id),
            ).with_for_update().first()
            if provider is None:
                raise LookupError("Provider not found")
            if provider.provider_type not in {"mpesa", "safaricom-api"}:
                raise ValueError("Only supported Daraja providers can be activated by this check")

            account_configuration = self._unprotect_configuration(provider.account_configuration or {})
            if account_configuration.get("shortcode") != normalized_shortcode:
                raise ValueError("Verified shortcode does not match the saved provider configuration")

            route = session.query(ProviderShortcodeRoute).filter_by(shortcode=normalized_shortcode).first()
            if route is not None and (route.tenant_id != str(tenant_id) or route.provider_id != provider.id):
                raise ProviderShortcodeConflict("This shortcode is already routed to another provider.")
            if route is None:
                route = ProviderShortcodeRoute(
                    id=f"psr_{uuid.uuid4().hex[:24]}",
                    shortcode=normalized_shortcode,
                    tenant_id=str(tenant_id),
                    provider_id=provider.id,
                    enabled=True,
                )
                session.add(route)
            else:
                route.enabled = True

            now = datetime.now(timezone.utc)
            provider.status = "active"
            provider.connection_status = "connected"
            provider.health_status = "degraded"
            provider.connection_checked_at = now
            provider.health_details = {
                "check": "daraja_c2b_register_url",
                "environment": environment,
                "reason_code": "callback_delivery_pending",
                "callback_status": "registered",
                "checked_at": now.isoformat(),
            }
            provider.updated_at = now
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=str(tenant_id),
                actor=str(actor_id),
                actor_id=str(actor_id),
                actor_type="user",
                action="provider.connection_test",
                category="operations",
                outcome="success",
                severity="info",
                resource_type="payment_provider",
                resource_id=provider.id,
                idempotency_key=f"provider.connection_test:{provider.id}:{uuid.uuid4().hex}",
                details={
                    "provider_type": provider.provider_type,
                    "connection_status": provider.connection_status,
                    "health_status": provider.health_status,
                    "environment": environment,
                    "callback_status": "tenant_routed",
                },
            ))
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except ProviderShortcodeConflict:
            session.rollback()
            raise
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_health(self, tenant_id: str, provider_id: str, status: str, details: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        return self._update_operational(tenant_id, provider_id, health_status=status, health_details=details or {})

    def _update_operational(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        actor_id: Optional[str] = None,
        audit_action: str = "provider.health_status_updated",
        outcome: str = "success",
        **values: Any,
    ) -> Optional[Dict[str, Any]]:
        if not str(tenant_id or "").strip():
            return None
        session: Session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(id=provider_id, tenant_id=str(tenant_id)).first()
            if provider is None:
                return None
            for key, value in values.items():
                setattr(provider, key, value)
            now = datetime.now(timezone.utc)
            provider.connection_checked_at = now
            provider.updated_at = now
            if actor_id:
                persist_audit_event(session, ActionAuditRecord(
                    tenant_id=str(tenant_id),
                    actor=str(actor_id),
                    actor_id=str(actor_id),
                    actor_type="user",
                    action=audit_action,
                    category="operations",
                    outcome=outcome,
                    severity="warning" if outcome != "success" else "info",
                    resource_type="payment_provider",
                    resource_id=provider.id,
                    idempotency_key=f"{audit_action}:{provider.id}:{uuid.uuid4().hex}",
                    details={
                        "provider_type": provider.provider_type,
                        "connection_status": provider.connection_status,
                        "health_status": provider.health_status,
                        "reason_code": (provider.health_details or {}).get("reason_code"),
                    },
                ))
            session.commit()
            session.refresh(provider)
            return self._serialize(provider)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()