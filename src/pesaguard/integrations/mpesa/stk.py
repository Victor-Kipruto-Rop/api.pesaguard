"""Organization-scoped STK Push requests and idempotent callback ingestion."""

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
    MpesaStkCorrelation,
    PaymentProvider,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from validators import validate_daraja_payload

from pesaguard.integrations.mpesa.configuration import (
    MpesaConfigurationError,
    MpesaConfigurationService,
)

_CALLBACK_TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_KENYAN_PHONE = re.compile(r"^254[17]\d{8}$")
_RECEIPT_NUMBER = re.compile(r"^[A-Za-z0-9]{6,20}$")


class MpesaStkService:
    def __init__(
        self,
        session_factory: sessionmaker,
        configuration_service: MpesaConfigurationService,
        ingestion_service: IngestionService,
    ) -> None:
        self.session_factory = session_factory
        self.configuration_service = configuration_service
        self.ingestion_service = ingestion_service

    @staticmethod
    def _normalize_phone(value: object) -> str:
        if not isinstance(value, str):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        phone = re.sub(r"[\s()-]", "", value)
        phone = phone.removeprefix("+")
        if phone.startswith("0") and len(phone) == 10:
            phone = "254" + phone[1:]
        if not _KENYAN_PHONE.fullmatch(phone):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        return phone

    @staticmethod
    def _metadata(payload: dict[str, Any]) -> dict[str, Any] | None:
        body = payload.get("Body")
        callback = body.get("stkCallback") if isinstance(body, dict) else None
        metadata = callback.get("CallbackMetadata") if isinstance(callback, dict) else None
        items = metadata.get("Item") if isinstance(metadata, dict) else None
        if not isinstance(items, list):
            return None
        return {
            item.get("Name"): item.get("Value")
            for item in items
            if isinstance(item, dict) and isinstance(item.get("Name"), str)
        }

    @staticmethod
    def _public_result(record: MpesaStkCorrelation) -> dict[str, Any]:
        return {
            "requestId": record.id,
            "merchantRequestId": record.merchant_request_id,
            "checkoutRequestId": record.checkout_request_id,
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
            record = session.query(MpesaStkCorrelation).filter_by(
                id=request_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).one_or_none()
            return self._public_result(record) if record is not None else None
        finally:
            session.close()
    def ingest_callback(
        self,
        environment: str,
        callback_token: object,
        payload: object,
    ) -> tuple[dict[str, Any], int]:
        if (
            environment not in {"sandbox", "production"}
            or not isinstance(callback_token, str)
            or not _CALLBACK_TOKEN.fullmatch(callback_token)
            or not isinstance(payload, dict)
        ):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        body = payload.get("Body")
        stk = body.get("stkCallback") if isinstance(body, dict) else None
        if not isinstance(stk, dict):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        merchant_id = stk.get("MerchantRequestID")
        checkout_id = stk.get("CheckoutRequestID")
        if (
            not isinstance(merchant_id, str)
            or not isinstance(checkout_id, str)
            or not merchant_id.strip()
            or not checkout_id.strip()
        ):
            return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
        callback_digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        token_digest = hashlib.sha256(callback_token.encode("ascii")).hexdigest()

        session = self.session_factory()
        try:
            correlation = session.query(MpesaStkCorrelation).filter_by(
                environment=environment,
                merchant_request_id=merchant_id.strip(),
                checkout_request_id=checkout_id.strip(),
            ).with_for_update().one_or_none()
            if correlation is None:
                return {"ResultCode": 1, "ResultDesc": "Unmatched callback"}, 404
            if not hmac.compare_digest(correlation.callback_token_digest, token_digest):
                return {"ResultCode": 1, "ResultDesc": "Unauthorized callback"}, 403
            if correlation.state in {"SUCCEEDED", "FAILED"}:
                if correlation.callback_payload_digest and hmac.compare_digest(
                    correlation.callback_payload_digest, callback_digest
                ):
                    return {"ResultCode": 0, "ResultDesc": "Duplicate callback accepted"}, 200
                return {"ResultCode": 1, "ResultDesc": "Conflicting callback"}, 409
            if correlation.state != "PENDING":
                return {"ResultCode": 1, "ResultDesc": "Request is not ready"}, 409

            result_code = stk.get("ResultCode")
            if isinstance(result_code, bool) or not isinstance(result_code, int):
                return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
            now = datetime.now(UTC)
            correlation.result_code = result_code
            correlation.callback_payload_digest = callback_digest
            correlation.callback_received_at = now
            correlation.updated_at = now
            if result_code != 0:
                correlation.state = "FAILED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback accepted"}, 200

            valid, _ = validate_daraja_payload(payload)
            metadata = self._metadata(payload)
            if not valid or metadata is None:
                return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
            try:
                actual_amount = Decimal(str(metadata["Amount"]))
                callback_phone = self._normalize_phone(str(metadata["PhoneNumber"]))
                transaction_time = datetime.strptime(
                    str(metadata["TransactionDate"]), "%Y%m%d%H%M%S"
                ).replace(tzinfo=ZoneInfo("Africa/Nairobi"))
            except (InvalidOperation, KeyError, TypeError, ValueError, MpesaConfigurationError):
                return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400
            if actual_amount != Decimal(correlation.amount) or not hmac.compare_digest(
                self.configuration_service.fingerprint(
                    callback_phone, purpose="stk-phone"
                ),
                correlation.phone_digest,
            ):
                return {"ResultCode": 1, "ResultDesc": "Callback details do not match"}, 400
            receipt = str(metadata["MpesaReceiptNumber"]).strip()
            if not _RECEIPT_NUMBER.fullmatch(receipt):
                return {"ResultCode": 1, "ResultDesc": "Invalid callback"}, 400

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

            ingestion_payload = dict(payload)
            ingestion_payload.update({
                "BusinessShortCode": integration.shortcode,
                "provider_account_id": integration.shortcode,
                "environment": environment,
                "Currency": "KES",
            })
            try:
                ingestion = self.ingestion_service.ingest(
                    "mpesa",
                    ingestion_payload,
                    tenant_id=correlation.tenant_id,
                    organization_id=correlation.organization_id,
                )
            except IngestionError:
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500
            if ingestion.result == ProcessResult.ERROR:
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500

            correlation.receipt_number = receipt
            correlation.transaction_at = transaction_time.astimezone(UTC)
            correlation.ingestion_idempotency_key = ingestion.envelope.idempotency_key
            if ingestion.result in {ProcessResult.QUARANTINED, ProcessResult.CONFLICT}:
                correlation.state = "FAILED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback received for review"}, 200

            correlation.state = "SUCCEEDED"
            session.commit()
            return {"ResultCode": 0, "ResultDesc": "Accepted"}, 200
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()
