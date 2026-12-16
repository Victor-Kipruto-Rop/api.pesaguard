"""Organization-scoped STK Push requests and idempotent callback ingestion."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request
from zoneinfo import ZoneInfo

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from event_store import ProcessResult
from ingestion import IngestionError, IngestionService
from models import (
    MpesaCallbackEndpoint,
    MpesaIntegration,
    MpesaServiceConfiguration,
    MpesaStkCorrelation,
    PaymentProvider,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_initiation_policy import require_mpesa_initiation
from validators import validate_daraja_payload


_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_CALLBACK_TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_KENYAN_PHONE = re.compile(r"^254[17]\d{8}$")
_RECEIPT_NUMBER = re.compile(r"^[A-Za-z0-9]{6,20}$")
_MAX_STK_AMOUNT = Decimal("150000")


class MpesaStkService:
    def __init__(
        self,
        session_factory: sessionmaker,
        configuration_service: MpesaConfigurationService,
        integrations: Any,
        ingestion_service: IngestionService,
        *,
        request_url: Callable[[Request, float], bytes] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.configuration_service = configuration_service
        self.integrations = integrations
        self.ingestion_service = ingestion_service
        self.request_url = request_url or configuration_service.request_url

    @staticmethod
    def _normalize_phone(value: object) -> str:
        if not isinstance(value, str):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        phone = re.sub(r"[\s()-]", "", value)
        if phone.startswith("+"):
            phone = phone[1:]
        if phone.startswith("0") and len(phone) == 10:
            phone = "254" + phone[1:]
        if not _KENYAN_PHONE.fullmatch(phone):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        return phone

    @staticmethod
    def _normalize_amount(value: object) -> Decimal:
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise MpesaConfigurationError(
                "invalid_request", "Enter the payment amount as a whole KES amount."
            )
        try:
            amount = Decimal(str(value))
        except (InvalidOperation, ValueError):
            raise MpesaConfigurationError(
                "invalid_request", "Enter the payment amount as a whole KES amount."
            ) from None
        if not amount.is_finite() or amount != amount.to_integral_value() or not 1 <= amount <= _MAX_STK_AMOUNT:
            raise MpesaConfigurationError(
                "invalid_request",
                "Enter a whole KES amount between 1 and 150,000.",
            )
        return amount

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
    def _callback_url(environment: str, token: str) -> str:
        base_url = os.getenv(
            "PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke"
        ).strip().rstrip("/")
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise MpesaConfigurationError(
                "callback_url_not_configured",
                "The secure M-Pesa callback URL is not available.",
                503,
            )
        return f"{base_url}/webhook/mpesa/{environment}/stk-push?token={token}"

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
    def initiate(
        self,
        tenant_id: str,
        organization_id: str,
        integration_id: str,
        *,
        phone_number: object,
        amount: object,
        idempotency_key: object,
        account_reference: object = "PESAGUARD",
        transaction_description: object = "Payment",
    ) -> dict[str, Any]:
        require_mpesa_initiation()
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise MpesaConfigurationError(
                "invalid_request", "A valid idempotency key is required."
            )
        phone = self._normalize_phone(phone_number)
        normalized_amount = self._normalize_amount(amount)
        if not isinstance(account_reference, str) or not re.fullmatch(
            r"[A-Za-z0-9 ._-]{1,12}", account_reference.strip()
        ):
            raise MpesaConfigurationError(
                "invalid_request", "Enter an account reference of up to 12 characters."
            )
        if not isinstance(transaction_description, str) or not re.fullmatch(
            r"[A-Za-z0-9 ._-]{1,13}", transaction_description.strip()
        ):
            raise MpesaConfigurationError(
                "invalid_request", "Enter a payment description of up to 13 characters."
            )

        phone_digest = self.configuration_service.fingerprint(
            phone, purpose="stk-phone"
        )
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).one_or_none()
            if integration is None:
                raise MpesaConfigurationError(
                    "configuration_not_found", "M-Pesa integration not found.", 404
                )
            require_mpesa_initiation(integration.environment)
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                service_code="STK_PUSH",
            ).one_or_none()
            provider = session.query(PaymentProvider).filter_by(
                id=integration.provider_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_type="mpesa",
            ).one_or_none()
            if (
                service is None
                or service.requirement_status != "DETECTED"
                or service.configuration_status != "CONFIGURED"
                or service.callback_status not in {"configured", "received"}
                or provider is None
                or provider.connection_status != "connected"
            ):
                raise MpesaConfigurationError(
                    "service_not_ready",
                    "Complete and verify the M-Pesa configuration before requesting a payment.",
                    409,
                )

            existing = session.query(MpesaStkCorrelation).filter_by(
                organization_id=organization_id,
                integration_id=integration_id,
                idempotency_key=idempotency_key,
            ).with_for_update().one_or_none()
            if existing is not None:
                if existing.amount != normalized_amount or not hmac.compare_digest(
                    existing.phone_digest, phone_digest
                ):
                    raise MpesaConfigurationError(
                        "idempotency_conflict",
                        "This payment request key was already used with different details.",
                        409,
                    )
                return self._public_result(existing)

            service_config = dict(service.service_configuration or {})
            account_type = integration.account_type
            shortcode = integration.shortcode
            environment = integration.environment
            transaction_type = str(
                service_config.get("transactionType")
                or (
                    "CustomerBuyGoodsOnline"
                    if account_type == "BUY_GOODS"
                    else "CustomerPayBillOnline"
                )
            )
            allowed_transaction_types = (
                {"CustomerBuyGoodsOnline"}
                if account_type == "BUY_GOODS"
                else {"CustomerPayBillOnline"}
            )
            if transaction_type not in allowed_transaction_types:
                raise MpesaConfigurationError(
                    "invalid_configuration",
                    "The saved M-Pesa transaction type is not supported for this account.",
                    409,
                )
            correlation_id = f"mpesa_stk_{secrets.token_hex(16)}"
            callback_token = secrets.token_urlsafe(32)
            callback_digest = hashlib.sha256(callback_token.encode("ascii")).hexdigest()
            now = datetime.now(timezone.utc)
            correlation = MpesaStkCorrelation(
                id=correlation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                environment=integration.environment,
                idempotency_key=idempotency_key,
                callback_token_digest=callback_digest,
                amount=normalized_amount,
                phone_digest=phone_digest,
                state="DISPATCHING",
                created_at=now,
                updated_at=now,
            )
            session.add(correlation)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                existing = session.query(MpesaStkCorrelation).filter_by(
                    organization_id=organization_id,
                    integration_id=integration_id,
                    idempotency_key=idempotency_key,
                ).one_or_none()
                if existing is not None:
                    return self._public_result(existing)
                raise MpesaConfigurationError(
                    "request_could_not_be_started",
                    "The payment request could not be started. Retry with a new request key.",
                    409,
                ) from None
        finally:
            session.close()

        host = "sandbox.safaricom.co.ke" if environment == "sandbox" else "api.safaricom.co.ke"
        try:
            with self.configuration_service.outbound_configuration(
                tenant_id,
                account_type,
                environment,
                organization_id=organization_id,
            ) as credentials:
                authorization = base64.b64encode(
                    f"{credentials['consumer_key']}:{credentials['consumer_secret']}".encode("utf-8")
                ).decode("ascii")
                token_request = Request(
                    f"https://{host}/oauth/v1/generate?grant_type=client_credentials",
                    headers={"Authorization": f"Basic {authorization}"},
                )
                token_payload = json.loads(self.request_url(token_request, 10).decode("utf-8"))
                access_token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
                if not isinstance(access_token, str) or not access_token:
                    raise ValueError("invalid authorization response")
                password_timestamp = datetime.now(
                    ZoneInfo("Africa/Nairobi")
                ).strftime("%Y%m%d%H%M%S")
                password = base64.b64encode(
                    f"{shortcode}{credentials['passkey']}{password_timestamp}".encode("utf-8")
                ).decode("ascii")
                callback_url = self._callback_url(environment, callback_token)
                request_body = {
                    "BusinessShortCode": shortcode,
                    "Password": password,
                    "Timestamp": password_timestamp,
                    "TransactionType": transaction_type,
                    "Amount": int(normalized_amount),
                    "PartyA": phone,
                    "PartyB": shortcode,
                    "PhoneNumber": phone,
                    "CallBackURL": callback_url,
                    "AccountReference": account_reference.strip(),
                    "TransactionDesc": transaction_description.strip(),
                }
                stk_request = Request(
                    f"https://{host}/mpesa/stkpush/v1/processrequest",
                    data=json.dumps(request_body).encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                    method="POST",
                )
                response = json.loads(self.request_url(stk_request, 10).decode("utf-8"))
                merchant_id = response.get("MerchantRequestID") if isinstance(response, dict) else None
                checkout_id = response.get("CheckoutRequestID") if isinstance(response, dict) else None
                if (
                    not isinstance(response, dict)
                    or str(response.get("ResponseCode")) != "0"
                    or not isinstance(merchant_id, str)
                    or not merchant_id.strip()
                    or not isinstance(checkout_id, str)
                    or not checkout_id.strip()
                ):
                    raise ValueError("invalid STK response")
                del access_token
        except MpesaConfigurationError:
            self._mark_dispatch_failed(correlation_id)
            raise
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, LookupError, json.JSONDecodeError):
            self._mark_dispatch_failed(correlation_id)
            raise MpesaConfigurationError(
                "daraja_request_failed",
                "The payment request could not be sent. Check the M-Pesa connection and retry.",
                502,
            ) from None

        session = self.session_factory()
        try:
            correlation = session.query(MpesaStkCorrelation).filter_by(
                id=correlation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                environment=environment,
            ).with_for_update().one_or_none()
            if correlation is None:
                raise MpesaConfigurationError(
                    "request_could_not_be_saved",
                    "The payment request could not be saved.",
                    503,
                )
            correlation.merchant_request_id = merchant_id.strip()
            correlation.checkout_request_id = checkout_id.strip()
            correlation.state = "PENDING"
            correlation.updated_at = datetime.now(timezone.utc)
            session.commit()
            return self._public_result(correlation)
        except IntegrityError:
            session.rollback()
            self._mark_dispatch_failed(correlation_id)
            raise MpesaConfigurationError(
                "request_correlation_conflict",
                "The payment request could not be safely correlated.",
                502,
            ) from None
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()

    def _mark_dispatch_failed(self, correlation_id: str) -> None:
        session = self.session_factory()
        try:
            correlation = session.query(MpesaStkCorrelation).filter_by(
                id=correlation_id
            ).with_for_update().one_or_none()
            if correlation is not None and correlation.state == "DISPATCHING":
                correlation.state = "DISPATCH_FAILED"
                correlation.updated_at = datetime.now(timezone.utc)
                session.commit()
        except SQLAlchemyError:
            session.rollback()
            raise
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
            now = datetime.now(timezone.utc)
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
                    "mpesa", ingestion_payload, tenant_id=correlation.tenant_id
                )
            except IngestionError:
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500
            if ingestion.result == ProcessResult.ERROR:
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500

            correlation.receipt_number = receipt
            correlation.transaction_at = transaction_time.astimezone(timezone.utc)
            correlation.ingestion_idempotency_key = ingestion.envelope.idempotency_key
            if ingestion.result in {ProcessResult.QUARANTINED, ProcessResult.CONFLICT}:
                correlation.state = "FAILED"
                session.commit()
                return {"ResultCode": 0, "ResultDesc": "Callback received for review"}, 200

            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=correlation.tenant_id,
                organization_id=correlation.organization_id,
                integration_id=correlation.integration_id,
                service_code="STK_PUSH",
            ).with_for_update().one_or_none()
            callback = session.query(MpesaCallbackEndpoint).filter_by(
                tenant_id=correlation.tenant_id,
                organization_id=correlation.organization_id,
                integration_id=correlation.integration_id,
                service_code="STK_PUSH",
                callback_type="callback",
            ).with_for_update().one_or_none()
            if service is None or callback is None:
                session.rollback()
                return {"ResultCode": 1, "ResultDesc": "Callback could not be processed"}, 500
            correlation.state = "SUCCEEDED"
            service.configuration_status = "CONFIGURED"
            service.authorization_status = "VERIFIED"
            service.verification_status = "VERIFIED"
            service.operational_status = "ENABLED"
            service.enabled = True
            service.callback_status = "received"
            service.last_callback_at = now
            service.last_verified_at = now
            service.updated_at = now
            callback.status = "received"
            callback.last_received_at = now
            callback.last_error_code = None
            callback.updated_at = now
            session.commit()
            return {"ResultCode": 0, "ResultDesc": "Accepted"}, 200
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()
