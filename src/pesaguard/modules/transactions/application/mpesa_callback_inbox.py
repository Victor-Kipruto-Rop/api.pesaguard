"""Durable tenant-scoped inbox for authenticated Daraja C2B confirmations."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError

from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value
from pesaguard_backend_pipeline.event_store import ProcessResult
from pesaguard_backend_pipeline.models import (
    MpesaCallbackInboxEvent,
    MpesaIntegration,
    MpesaServiceConfiguration,
    PaymentProvider,
)
from pesaguard.infrastructure.cache.redis import create_redis_client
from pesaguard.modules.transactions.application.ingestion import (
    IngestionError,
    IngestionService,
)
from pesaguard_backend_pipeline.logging_utils import bind_observability_context
from otel_tracing import extract_trace_context

logger = logging.getLogger("pesaguard.mpesa.callback_inbox")

_LEASE_SECONDS = 300
_MAX_BATCH_SIZE = 100
_MAX_ATTEMPTS = 5


@dataclass(frozen=True)
class CallbackReceipt:
    event_id: str
    status: str
    created: bool


@dataclass(frozen=True)
class _ClaimedEvent:
    event_id: str
    tenant_id: str
    organization_id: str | None
    integration_id: str | None
    environment: str
    provider_account_scope: str
    payload_ciphertext: str
    lease_owner: str
    attempt_count: int
    max_attempts: int


class MpesaCallbackInbox:
    """Persist raw evidence first, then process callbacks idempotently in a worker."""

    def __init__(
        self,
        session_factory: Callable[[], Any],
        ingestion_service: IngestionService,
    ) -> None:
        self._session_factory = session_factory
        self._ingestion_service = ingestion_service

    def accept_confirmation(
        self,
        *,
        tenant_id: str,
        organization_id: str | None,
        integration_id: str | None,
        environment: str,
        shortcode: str,
        payload: Mapping[str, Any],
    ) -> CallbackReceipt:
        tenant = tenant_id.strip()
        organization = str(organization_id or "").strip()
        shortcode_value = shortcode.strip()
        if not tenant or not organization or not shortcode_value:
            raise ValueError("tenant, organization, and provider account context are required")
        if environment not in {"sandbox", "production", "legacy"}:
            raise ValueError("unsupported callback environment")

        payload_copy = dict(payload)
        identity_payload = dict(payload_copy)
        identity_payload.pop("traceparent", None)
        identity_payload.pop("correlation_id", None)
        canonical_payload = json.dumps(
            identity_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        payload_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        raw_transaction_id = payload_copy.get("TransID")
        transaction_id = (
            str(raw_transaction_id).strip()
            if raw_transaction_id is not None
            else ""
        )
        if not transaction_id or len(transaction_id) > 255:
            transaction_id = f"invalid:{payload_hash[:48]}"
        provider_account_scope = (
            f"{environment}:{integration_id or shortcode_value}"
        )[:255]
        identity = {
            "tenant_id": tenant,
            "provider_account_scope": provider_account_scope,
            "provider_transaction_id": transaction_id,
            "payload_hash": payload_hash,
        }

        session = self._session_factory()
        try:
            if environment != "legacy":
                if not organization_id or not integration_id:
                    raise PermissionError("M-Pesa source scope is unavailable")
                integration = session.query(MpesaIntegration).filter_by(
                    id=integration_id,
                    tenant_id=tenant,
                    organization_id=organization,
                    environment=environment,
                    shortcode=shortcode_value,
                ).with_for_update().one_or_none()
                provider = (
                    session.query(PaymentProvider).filter_by(
                        id=integration.provider_id,
                        tenant_id=tenant,
                        organization_id=organization_id,
                        provider_type="mpesa",
                        status="active",
                        connection_status="connected",
                    ).with_for_update().one_or_none()
                    if integration is not None
                    else None
                )
                service = session.query(MpesaServiceConfiguration).filter_by(
                    tenant_id=tenant,
                    organization_id=organization_id,
                    integration_id=integration_id,
                    service_code="C2B",
                    enabled=True,
                    operational_status="ENABLED",
                    authorization_status="VERIFIED",
                    verification_status="VERIFIED",
                ).with_for_update().one_or_none()
                if integration is None or provider is None or service is None:
                    raise PermissionError("M-Pesa source is disabled or unavailable")

            existing = session.query(MpesaCallbackInboxEvent).filter_by(**identity).one_or_none()
            if existing is not None:
                return CallbackReceipt(existing.id, existing.status, False)

            event = MpesaCallbackInboxEvent(
                **identity,
                organization_id=organization_id,
                integration_id=integration_id,
                environment=environment,
                payload_ciphertext=encrypt_value(payload_copy),
            )
            session.add(event)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                existing = session.query(MpesaCallbackInboxEvent).filter_by(**identity).one_or_none()
                if existing is None:
                    raise
                return CallbackReceipt(existing.id, existing.status, False)
            return CallbackReceipt(event.id, event.status, True)
        finally:
            session.close()

    def drain(self, *, limit: int = 50, now: datetime | None = None) -> dict[str, int | str]:
        bounded_limit = max(1, min(_MAX_BATCH_SIZE, int(limit)))
        instant = _as_utc(now or datetime.now(timezone.utc))
        claimed, exhausted = self._claim_due(bounded_limit, instant)
        stats: dict[str, int | str] = {
            "status": "ok",
            "claimed": len(claimed),
            "processed": 0,
            "quarantined": 0,
            "retrying": 0,
            "dead_letter": exhausted,
        }

        for event in claimed:
            try:
                payload = decrypt_value(event.payload_ciphertext)
                if not isinstance(payload, dict):
                    raise IngestionError("The stored callback payload is invalid.")
                payload = dict(payload)
                if event.integration_id is not None:
                    payload["provider_account_id"] = event.integration_id
                elif event.environment == "legacy":
                    account_prefix = "legacy:"
                    if not event.provider_account_scope.startswith(account_prefix):
                        raise IngestionError("The stored callback account scope is invalid.")
                    shortcode = event.provider_account_scope[len(account_prefix):]
                    if not shortcode:
                        raise IngestionError("The stored callback account scope is invalid.")
                    payload["provider_account_id"] = shortcode
                    payload["BusinessShortCode"] = shortcode
                else:
                    raise IngestionError("The stored callback integration scope is invalid.")
                if event.environment != "legacy":
                    payload["environment"] = event.environment
                traceparent = str(payload.pop("traceparent", "") or "").strip()
                correlation_id = str(payload.pop("correlation_id", "") or "").strip()
                trace_context = extract_trace_context({"traceparent": traceparent})
                if trace_context:
                    bind_observability_context(
                        correlation_id=correlation_id or event.event_id,
                        trace_id=trace_context["trace_id"],
                        span_id=trace_context["span_id"],
                        traceparent=traceparent,
                        tenant_id=event.tenant_id,
                    )
                result = self._ingestion_service.ingest(
                    "mpesa",
                    payload,
                    tenant_id=event.tenant_id,
                    organization_id=event.organization_id or "",
                )
            except IngestionError:
                if self._finish(event, status="quarantined", error_code="invalid_payload"):
                    stats["quarantined"] += 1
            except Exception as error:
                logger.error(
                    "M-Pesa callback inbox processing failed (event_id=%s, error_type=%s)",
                    event.event_id,
                    type(error).__name__,
                )
                final_status = self._retry_or_dead_letter(
                    event,
                    error_code="processing_error",
                )
                stats["dead_letter" if final_status == "dead_letter" else "retrying"] += 1
            else:
                if result.result in {ProcessResult.STORED, ProcessResult.DUPLICATE}:
                    if self._finish(event, status="processed"):
                        stats["processed"] += 1
                        self._warm_processed_cache(result)
                elif result.result in {ProcessResult.CONFLICT, ProcessResult.QUARANTINED}:
                    if self._finish(
                        event,
                        status="quarantined",
                        error_code="transaction_quarantined",
                    ):
                        stats["quarantined"] += 1
                else:
                    final_status = self._retry_or_dead_letter(
                        event,
                        error_code="transaction_persistence_failed",
                    )
                    stats["dead_letter" if final_status == "dead_letter" else "retrying"] += 1

        if stats["retrying"] or stats["dead_letter"]:
            stats["status"] = "partial_failure"
        return stats

    @staticmethod
    def _warm_processed_cache(result: Any) -> None:
        try:
            redis_conn = create_redis_client(
                os.getenv("REDIS_URL", "redis://localhost:6379/0"),
                socket_connect_timeout=2,
            )
            redis_conn.set(
                f"processed:{result.envelope.idempotency_key}",
                "1",
                ex=86400,
            )
            redis_conn.set(
                f"processed_trans_id:{result.envelope.external_reference}",
                "1",
                ex=86400,
            )
        except Exception as error:
            logger.debug(
                "M-Pesa transaction cache warm skipped (error_type=%s)",
                type(error).__name__,
            )

    def _claim_due(
        self,
        limit: int,
        now: datetime,
    ) -> tuple[list[_ClaimedEvent], int]:
        owner = f"mpesa-callback-worker-{uuid.uuid4().hex}"
        lease_expires = now + timedelta(seconds=_LEASE_SECONDS)
        claimed: list[_ClaimedEvent] = []
        exhausted = 0
        session = self._session_factory()
        try:
            eligible = or_(
                and_(
                    MpesaCallbackInboxEvent.status.in_(("pending", "retrying")),
                    MpesaCallbackInboxEvent.available_at <= now,
                ),
                and_(
                    MpesaCallbackInboxEvent.status == "processing",
                    MpesaCallbackInboxEvent.lease_expires_at <= now,
                ),
            )
            rows = (
                session.query(MpesaCallbackInboxEvent)
                .filter(eligible)
                .order_by(
                    MpesaCallbackInboxEvent.available_at.asc(),
                    MpesaCallbackInboxEvent.received_at.asc(),
                )
                .limit(limit)
                .with_for_update(skip_locked=True)
                .all()
            )
            for row in rows:
                if row.attempt_count >= row.max_attempts:
                    row.status = "dead_letter"
                    row.lease_owner = None
                    row.lease_expires_at = None
                    row.last_error_code = "retry_exhausted"
                    row.updated_at = now
                    exhausted += 1
                    continue
                row.status = "processing"
                row.attempt_count += 1
                row.lease_owner = owner
                row.lease_expires_at = lease_expires
                row.updated_at = now
                claimed.append(
                    _ClaimedEvent(
                        event_id=row.id,
                        tenant_id=row.tenant_id,
                        organization_id=row.organization_id,
                        integration_id=row.integration_id,
                        environment=row.environment,
                        provider_account_scope=row.provider_account_scope,
                        payload_ciphertext=row.payload_ciphertext,
                        lease_owner=owner,
                        attempt_count=row.attempt_count,
                        max_attempts=row.max_attempts,
                    )
                )
            session.commit()
            return claimed, exhausted
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _finish(
        self,
        event: _ClaimedEvent,
        *,
        status: str,
        error_code: str | None = None,
    ) -> bool:
        now = datetime.now(timezone.utc)
        session = self._session_factory()
        try:
            row = (
                session.query(MpesaCallbackInboxEvent)
                .filter_by(
                    id=event.event_id,
                    status="processing",
                    lease_owner=event.lease_owner,
                )
                .with_for_update()
                .one_or_none()
            )
            if row is None:
                return False
            row.status = status
            row.last_error_code = error_code
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            if status in {"processed", "quarantined", "dead_letter"}:
                row.processed_at = now
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _retry_or_dead_letter(
        self,
        event: _ClaimedEvent,
        *,
        error_code: str,
    ) -> str:
        now = datetime.now(timezone.utc)
        if event.attempt_count >= event.max_attempts:
            return "dead_letter" if self._finish(
                event,
                status="dead_letter",
                error_code=error_code,
            ) else "retrying"
        delay_seconds = min(15 * (2 ** max(0, event.attempt_count - 1)), 900)
        session = self._session_factory()
        try:
            row = (
                session.query(MpesaCallbackInboxEvent)
                .filter_by(
                    id=event.event_id,
                    status="processing",
                    lease_owner=event.lease_owner,
                )
                .with_for_update()
                .one_or_none()
            )
            if row is None:
                return "retrying"
            row.status = "retrying"
            row.available_at = now + timedelta(seconds=delay_seconds)
            row.last_error_code = error_code
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            session.commit()
            return "retrying"
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
