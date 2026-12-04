"""Short-lived authenticated encryption for secure notification delivery."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from pesaguard_backend_pipeline.models import OrganizationInvitation
from pesaguard.modules.notifications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
)

_TOKEN_PURPOSES = {
    "email_verification_reminder",
    "invitation_expiring",
}


class DeliveryCapabilityError(ValueError):
    """A notification capability cannot be safely used."""


def _decode_key(value: str, *, name: str) -> bytes:
    encoded = value.strip()
    if not encoded:
        raise DeliveryCapabilityError(f"{name} is not configured")
    try:
        decoded = base64.b64decode(
            encoded + "=" * (-len(encoded) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error) as exc:
        raise DeliveryCapabilityError(f"{name} must be base64-encoded") from exc
    if len(decoded) != 32:
        raise DeliveryCapabilityError(f"{name} must decode to exactly 32 bytes")
    return decoded


def _keyring() -> dict[int, bytes]:
    current_version_value = os.getenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1").strip()
    try:
        current_version = int(current_version_value)
    except ValueError as exc:
        raise DeliveryCapabilityError("email delivery key version is invalid") from exc
    if current_version <= 0:
        raise DeliveryCapabilityError("email delivery key version is invalid")

    current = _decode_key(
        os.getenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", ""),
        name="PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
    )
    keys = {current_version: current}
    previous_value = os.getenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS", "").strip()
    previous_version_value = os.getenv(
        "PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION", ""
    ).strip()
    if bool(previous_value) != bool(previous_version_value):
        raise DeliveryCapabilityError(
            "previous email delivery key and version must be configured together"
        )
    if previous_value:
        try:
            previous_version = int(previous_version_value)
        except ValueError as exc:
            raise DeliveryCapabilityError("previous email delivery key version is invalid") from exc
        if previous_version <= 0 or previous_version == current_version:
            raise DeliveryCapabilityError("previous email delivery key version is invalid")
        previous = _decode_key(
            previous_value,
            name="PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS",
        )
        if hmac.compare_digest(previous, current):
            raise DeliveryCapabilityError("current and previous email delivery keys must differ")
        keys[previous_version] = previous
    return keys


def _canonical_time(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _recipient_hash(recipient: str) -> str:
    return hashlib.sha256(recipient.strip().lower().encode("utf-8")).hexdigest()


def _associated_data(
    *,
    capability_id: str,
    notification_id: str | None,
    event_id: str | None,
    aad_version: int,
    tenant_id: str,
    recipient: str,
    purpose: str,
    related_token_id: str | None,
    related_invitation_id: str | None,
    expires_at: datetime,
    key_version: int,
) -> bytes:
    values = {
        "capability_id": capability_id,
        "tenant_id": tenant_id,
        "recipient": recipient.strip().lower(),
        "purpose": purpose,
        "related_token_id": related_token_id,
        "related_invitation_id": related_invitation_id,
        "expires_at": _canonical_time(expires_at),
        "key_version": key_version,
    }
    if aad_version == 1:
        values["notification_id"] = notification_id
    elif aad_version == 2 and event_id:
        values["event_id"] = event_id
    else:
        raise DeliveryCapabilityError("delivery capability binding version is invalid")
    return json.dumps(values, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_delivery_capability(
    *,
    capability_id: str,
    notification_id: str | None,
    event_id: str | None = None,
    tenant_id: str,
    recipient: str,
    purpose: str,
    related_token_id: str | None,
    related_invitation_id: str | None,
    expires_at: datetime,
    secret_values: dict[str, str],
) -> CommunicationEmailDeliveryCapability:
    if purpose not in _TOKEN_PURPOSES:
        raise DeliveryCapabilityError("unsupported secure email purpose")
    if purpose == "email_verification_reminder":
        if related_token_id is None or related_invitation_id is not None:
            raise DeliveryCapabilityError("verification capability resource is invalid")
        if set(secret_values) != {"code"} or not re.fullmatch(
            r"[0-9]{6}", secret_values["code"]
        ):
            raise DeliveryCapabilityError("verification capability payload is invalid")
    else:
        if related_invitation_id is None or related_token_id is not None:
            raise DeliveryCapabilityError("invitation capability resource is invalid")
        if set(secret_values) != {"token"} or not re.fullmatch(
            r"[A-Za-z0-9_-]{40,64}", secret_values["token"]
        ):
            raise DeliveryCapabilityError("invitation capability payload is invalid")

    aad_version = 2 if event_id else 1
    if notification_id is None and (
        purpose != "invitation_expiring" or aad_version != 2
    ):
        raise DeliveryCapabilityError(
            "only event-bound invitation capabilities may be staged"
        )
    version, key = next(iter(_keyring().items()))
    nonce = secrets.token_bytes(12)
    capability = CommunicationEmailDeliveryCapability(
        id=capability_id,
        tenant_id=tenant_id,
        notification_id=notification_id,
        event_id=event_id,
        aad_version=aad_version,
        purpose=purpose,
        recipient_binding_hash=_recipient_hash(recipient),
        related_token_id=related_token_id,
        related_invitation_id=related_invitation_id,
        key_version=version,
        nonce=nonce,
        ciphertext=b"",
        expires_at=expires_at,
    )
    aad = _associated_data(
        capability_id=capability.id,
        notification_id=notification_id,
        event_id=event_id,
        aad_version=aad_version,
        tenant_id=tenant_id,
        recipient=(
            _recipient_hash(recipient)
            if aad_version == 2
            else recipient
        ),
        purpose=purpose,
        related_token_id=related_token_id,
        related_invitation_id=related_invitation_id,
        expires_at=expires_at,
        key_version=version,
    )
    plaintext = json.dumps(secret_values, sort_keys=True, separators=(",", ":")).encode("utf-8")
    capability.ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return capability


def invitation_expiring_event_id(invitation: OrganizationInvitation) -> str:
    expires_at = invitation.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    expiry = expires_at.astimezone(timezone.utc).isoformat()
    return (
        f"organization.invitation_expiring:{invitation.tenant_id}:"
        f"{invitation.id}:{expiry}"
    )


def create_invitation_issuance_capability(
    session,
    invitation: OrganizationInvitation,
    token: str,
) -> CommunicationEmailDeliveryCapability:
    if invitation.expires_at is None:
        raise DeliveryCapabilityError("invitation expiry is unavailable")
    capability = create_delivery_capability(
        capability_id=f"email_cap_{secrets.token_hex(16)}",
        notification_id=None,
        event_id=invitation_expiring_event_id(invitation),
        tenant_id=invitation.tenant_id,
        recipient=invitation.email,
        purpose="invitation_expiring",
        related_token_id=None,
        related_invitation_id=invitation.id,
        expires_at=invitation.expires_at,
        secret_values={"token": token},
    )
    session.add(capability)
    return capability


def decrypt_delivery_capability(
    capability: CommunicationEmailDeliveryCapability,
    notification: CommunicationNotification,
    *,
    now: datetime | None = None,
) -> dict[str, str]:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if capability.expires_at.tzinfo is None:
        expires_at = capability.expires_at.replace(tzinfo=timezone.utc)
    else:
        expires_at = capability.expires_at
    if expires_at <= now.astimezone(timezone.utc):
        raise DeliveryCapabilityError("delivery capability expired")
    if (
        capability.notification_id != notification.id
        or capability.tenant_id != notification.tenant_id
        or capability.purpose not in _TOKEN_PURPOSES
        or not hmac.compare_digest(
            capability.recipient_binding_hash,
            _recipient_hash(notification.recipient),
        )
    ):
        raise DeliveryCapabilityError("delivery capability binding is invalid")
    metadata = notification.metadata_json if isinstance(notification.metadata_json, dict) else {}
    if capability.aad_version == 2 and (
        not capability.event_id
        or metadata.get("event_id") != capability.event_id
    ):
        raise DeliveryCapabilityError("delivery capability event binding is invalid")
    keys = _keyring()
    key = keys.get(capability.key_version)
    if key is None:
        raise DeliveryCapabilityError("delivery capability key version is unavailable")
    aad = _associated_data(
        capability_id=capability.id,
        notification_id=notification.id,
        event_id=capability.event_id,
        aad_version=capability.aad_version,
        tenant_id=notification.tenant_id,
        recipient=(
            capability.recipient_binding_hash
            if capability.aad_version == 2
            else notification.recipient
        ),
        purpose=capability.purpose,
        related_token_id=capability.related_token_id,
        related_invitation_id=capability.related_invitation_id,
        expires_at=expires_at,
        key_version=capability.key_version,
    )
    try:
        plaintext = AESGCM(key).decrypt(capability.nonce, capability.ciphertext, aad)
        payload: Any = json.loads(plaintext)
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise DeliveryCapabilityError("delivery capability authentication failed") from exc
    if not isinstance(payload, dict) or any(
        not isinstance(value, str) for value in payload.values()
    ):
        raise DeliveryCapabilityError("delivery capability payload is invalid")
    expected_fields = {"code"} if capability.purpose == "email_verification_reminder" else {"token"}
    if set(payload) != expected_fields:
        raise DeliveryCapabilityError("delivery capability payload is invalid")
    if capability.purpose == "email_verification_reminder" and not re.fullmatch(
        r"[0-9]{6}", payload["code"]
    ):
        raise DeliveryCapabilityError("delivery capability payload is invalid")
    if capability.purpose == "invitation_expiring" and not re.fullmatch(
        r"[A-Za-z0-9_-]{40,64}", payload["token"]
    ):
        raise DeliveryCapabilityError("delivery capability payload is invalid")
    return payload


def reencrypt_delivery_capabilities(
    session,
    *,
    now: datetime | None = None,
) -> int:
    """Re-encrypt valid capabilities to the active key without changing AAD lifecycle."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    keys = _keyring()
    current_version = int(
        os.getenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1").strip()
    )
    current_key = keys[current_version]
    reencrypted = 0
    capabilities = (
        session.query(CommunicationEmailDeliveryCapability)
        .filter(
            CommunicationEmailDeliveryCapability.expires_at > now,
            CommunicationEmailDeliveryCapability.key_version != current_version,
        )
        .with_for_update(skip_locked=True)
        .all()
    )
    for capability in capabilities:
        notification = (
            session.query(CommunicationNotification).filter_by(
                id=capability.notification_id,
                tenant_id=capability.tenant_id,
            ).one_or_none()
            if capability.notification_id
            else None
        )
        if capability.aad_version == 1:
            if notification is None:
                continue
            payload = decrypt_delivery_capability(
                capability,
                notification,
                now=now,
            )
        elif capability.aad_version == 2:
            old_key = keys.get(capability.key_version)
            if old_key is None:
                continue
            aad = _associated_data(
                capability_id=capability.id,
                notification_id=None,
                event_id=capability.event_id,
                aad_version=2,
                tenant_id=capability.tenant_id,
                recipient=capability.recipient_binding_hash,
                purpose=capability.purpose,
                related_token_id=capability.related_token_id,
                related_invitation_id=capability.related_invitation_id,
                expires_at=capability.expires_at,
                key_version=capability.key_version,
            )
            try:
                plaintext = AESGCM(old_key).decrypt(
                    capability.nonce,
                    capability.ciphertext,
                    aad,
                )
                payload = json.loads(plaintext)
            except (InvalidTag, ValueError, UnicodeDecodeError):
                continue
        else:
            continue
        if not isinstance(payload, dict):
            continue
        nonce = secrets.token_bytes(12)
        aad = _associated_data(
            capability_id=capability.id,
            notification_id=capability.notification_id,
            event_id=capability.event_id,
            aad_version=capability.aad_version,
            tenant_id=capability.tenant_id,
            recipient=(
                capability.recipient_binding_hash
                if capability.aad_version == 2
                else (
                    notification.recipient
                    if notification is not None
                    else ""
                )
            ),
            purpose=capability.purpose,
            related_token_id=capability.related_token_id,
            related_invitation_id=capability.related_invitation_id,
            expires_at=capability.expires_at,
            key_version=current_version,
        )
        plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        capability.nonce = nonce
        capability.ciphertext = AESGCM(current_key).encrypt(nonce, plaintext, aad)
        capability.key_version = current_version
        reencrypted += 1
    return reencrypted
