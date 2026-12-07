"""Read-only status and legacy callback handling for prior Daraja operations."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from zoneinfo import ZoneInfo

from pesaguard_backend_pipeline.event_store import ProcessResult
from ingestion import IngestionError, IngestionService
from pesaguard_backend_pipeline.models import (
    MpesaIntegration,
    MpesaOperationCorrelation,
    PaymentProvider,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

_CALLBACK_TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_TRANSACTION_ID = re.compile(r"^[A-Za-z0-9]{6,32}$")
_LEGACY_CALLBACK_CODES = frozenset({"B2C", "B2B", "REVERSAL"})


class MpesaOperationService:
    def __init__(
        self,
        session_factory: sessionmaker,
        ingestion_service: IngestionService,
    ) -> None:
        self.session_factory = session_factory
        self.ingestion_service = ingestion_service

    @staticmethod
    def _public_result(record: MpesaOperationCorrelation) -> dict[str, Any]:
        return {
            "requestId": record.id,
            "serviceCode": record.service_code,
            "status": record.state.lower(),
        }

    def get_status(
        self,
        tenant_id: str,
        organization_id: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        session = self.session_factory()
        try:
            record = session.query(MpesaOperationCorrelation).filter_by(
                id=request_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).one_or_none()
            return self._public_result(record) if record is not None else None
        finally:
            session.close()

    @staticmethod
    def _result_parameters(result: dict[str, Any]) -> dict[str, Any]:
        parameters = result.get("ResultParameters")
        values = parameters.get("ResultParameter") if isinstance(parameters, dict) else None
        if not isinstance(values, list):
            return {}
        return {
            item.get("Key"): item.get("Value")
            for item in values
            if isinstance(item, dict) and isinstance(item.get("Key"), str)
        }

    @staticmethod
    def _provider_datetime(value: object) -> datetime | None:
        if not isinstance(value, str):
            return None
        try:
            return datetime.strptime(value, "%Y%m%d%H%M%S").replace(
                tzinfo=ZoneInfo("Africa/Nairobi")
            ).astimezone(UTC)
        except ValueError:
            return None

    def ingest_callback(
        self,
        environment: str,
        service_code: str,
        callback_type: str,
        callback_token: object,
        payload: object,
    ) -> tuple[dict[str, Any], int]:
        if (
            environment not in {"sandbox", "production"}
            or service_code not in _LEGACY_CALLBACK_CODES
            or callback_type not in {"result", "timeout"}
            or not isinstance(callback_token, str)
            or not _CALLBACK_TOKEN.fullmatch(callback_token)
            or not isinstance(payload, dict)
        ):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        result = payload.get("Result")
        if not isinstance(result, dict):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        originator_id = result.get("OriginatorConversationID")
        conversation_id = result.get("ConversationID")
        if (
            not isinstance(originator_id, str)
            or not originator_id.strip()
            or not isinstance(conversation_id, str)
            or not conversation_id.strip()
        ):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        payload_digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        token_digest = hashlib.sha256(callback_token.encode("ascii")).hexdigest()
        session = self.session_factory()
        try:
            correlation = session.query(MpesaOperationCorrelation).filter_by(
                environment=environment,
                service_code=service_code,
                originator_conversation_id=originator_id.strip(),
                conversation_id=conversation_id.strip(),
            ).with_for_update().one_or_none()
            if correlation is None:
                return {"ResultCode": 1, "ResultDesc": "Unmatched callback"}, 404
            if not hmac.compare_digest(correlation.callback_token_digest, token_digest):
                return {"ResultCode": 1, "ResultDesc": "Unauthorized callback"}, 403
            if correlation.state in {"SUCCEEDED", "FAILED", "TIMED_OUT", "REVIEW_REQUIRED"}:
                if correlation.callback_payload_digest and hmac.compare_digest(
                    correlation.callback_payload_digest, payload_digest
                ):
                    return {"ResultCode": 0, "ResultDesc": "Duplicate callback accepted"}, 200
                return {"ResultCode": 1, "ResultDesc": "Conflicting callback"}, 409
            if correlation.state != "PENDING":
                return {"ResultCode": 1, "ResultDesc": "Request is not ready"}, 409

            now = datetime.now(UTC)
            if callback_type == "timeout":
                correlation.callback_payload_digest = payload_digest
                correlation.callback_received_at = now
                correlation.updated_at = now
                correlation.state = "TIMED_OUT"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback accepted"}, 200

            raw_result_code = result.get("ResultCode")
            if isinstance(raw_result_code, bool) or not str(raw_result_code).isdigit():
                return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
            result_code = int(raw_result_code)
            correlation.callback_payload_digest = payload_digest
            correlation.callback_received_at = now
            correlation.updated_at = now
            correlation.result_code = result_code
            if result_code != 0:
                correlation.state = "FAILED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback accepted"}, 200

            parameters = self._result_parameters(result)
            receipt = str(
                parameters.get("TransactionReceipt")
                or result.get("TransactionID")
                or ""
            ).strip()
            actual_amount = parameters.get("TransactionAmount")
            transaction_at = self._provider_datetime(
                parameters.get("TransactionCompletedDateTime")
            )
            if (
                not _TRANSACTION_ID.fullmatch(receipt)
                or actual_amount is None
                or transaction_at is None
            ):
                correlation.state = "REVIEW_REQUIRED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback received for review"}, 200
            try:
                callback_amount = Decimal(str(actual_amount))
            except (InvalidOperation, ValueError):
                callback_amount = Decimal(-1)
            if callback_amount != Decimal(correlation.amount):
                correlation.state = "REVIEW_REQUIRED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback received for review"}, 200

            integration = session.query(MpesaIntegration).filter_by(
                id=correlation.integration_id,
                tenant_id=correlation.tenant_id,
                organization_id=correlation.organization_id,
                environment=environment,
            ).one_or_none()
            provider = session.query(PaymentProvider).filter_by(
                id=integration.provider_id,
                tenant_id=correlation.tenant_id,
                organization_id=correlation.organization_id,
                provider_type="mpesa",
                status="active",
                connection_status="connected",
            ).one_or_none() if integration else None
            if integration is None or provider is None:
                return {"ResultCode": 1, "ResultDesc": "Unmatched callback"}, 404

            try:
                ingestion = self.ingestion_service.ingest_mpesa_operation(
                    {
                        "provider_transaction_id": receipt,
                        "amount": str(correlation.amount),
                        "currency": "KES",
                        "transaction_type": service_code,
                        "provider_account_id": integration.shortcode,
                        "timestamp": transaction_at.isoformat(),
                        "phone_number": "unknown",
                        "account_reference": correlation.party_masked or service_code,
                        "original_transaction_id": correlation.original_transaction_id,
                    },
                    tenant_id=correlation.tenant_id,
                    organization_id=correlation.organization_id,
                )
            except IngestionError:
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500
            if ingestion.result in {ProcessResult.ERROR, ProcessResult.QUARANTINED, ProcessResult.CONFLICT}:
                correlation.state = "REVIEW_REQUIRED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback received for review"}, 200

            correlation.provider_transaction_id = receipt
            correlation.transaction_at = transaction_at
            correlation.ingestion_idempotency_key = ingestion.envelope.idempotency_key
            correlation.state = "SUCCEEDED"
            session.commit()
            return {"ResultCode": 0, "ResultDesc": "Accepted"}, 200
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()
