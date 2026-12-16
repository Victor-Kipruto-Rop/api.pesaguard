"""Organization-scoped Daraja B2C, B2B, and reversal operations."""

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
from sqlalchemy.orm import Session, sessionmaker

from event_store import ProcessResult
from ingestion import IngestionError, IngestionService
from models import (
    MpesaCallbackEndpoint,
    MpesaIntegration,
    MpesaOperationCorrelation,
    MpesaServiceConfiguration,
    PaymentProvider,
    Transaction,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_initiation_policy import require_mpesa_initiation


_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_CALLBACK_TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_KENYAN_PHONE = re.compile(r"^254[17]\d{8}$")
_SHORTCODE = re.compile(r"^[0-9]{5,12}$")
_TRANSACTION_ID = re.compile(r"^[A-Za-z0-9]{6,32}$")
_MAX_AMOUNT = Decimal("9999999999999999")
_COMMANDS = {
    "B2C": {"BusinessPayment", "SalaryPayment", "PromotionPayment"},
    "B2B": {"BusinessPayBill", "BusinessBuyGoods"},
    "REVERSAL": {"TransactionReversal"},
}
_ENDPOINTS = {
    "B2C": "/mpesa/b2c/v3/paymentrequest",
    "B2B": "/mpesa/b2b/v1/paymentrequest",
    "REVERSAL": "/mpesa/reversal/v1/request",
}


class MpesaOperationService:
    def __init__(
        self,
        session_factory: sessionmaker,
        configuration_service: MpesaConfigurationService,
        ingestion_service: IngestionService,
        *,
        request_url: Callable[[Request, float], bytes] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.configuration_service = configuration_service
        self.ingestion_service = ingestion_service
        self.request_url = request_url or configuration_service.request_url

    @staticmethod
    def _normalize_amount(value: object) -> Decimal:
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise MpesaConfigurationError(
                "invalid_request", "Enter the amount as a whole KES amount."
            )
        try:
            amount = Decimal(str(value))
        except (InvalidOperation, ValueError):
            raise MpesaConfigurationError(
                "invalid_request", "Enter the amount as a whole KES amount."
            ) from None
        if (
            not amount.is_finite()
            or amount != amount.to_integral_value()
            or not 1 <= amount <= _MAX_AMOUNT
        ):
            raise MpesaConfigurationError(
                "invalid_request", "Enter a whole KES amount greater than zero."
            )
        return amount

    @staticmethod
    def _normalize_phone(value: object) -> str:
        if not isinstance(value, str):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        phone = re.sub(r"[\s()-]", "", value)
        if phone.startswith("+"):
            phone = phone[1:]
        if phone.startswith("0") and len(phone) == 10:
            phone = f"254{phone[1:]}"
        if not _KENYAN_PHONE.fullmatch(phone):
            raise MpesaConfigurationError("invalid_request", "Enter a valid Kenyan phone number.")
        return phone

    @staticmethod
    def _text(value: object, field: str, maximum: int, *, required: bool) -> str:
        if not isinstance(value, str):
            if required:
                raise MpesaConfigurationError("invalid_request", f"Enter a valid {field}.")
            return ""
        normalized = value.strip()
        if (required and not normalized) or len(normalized) > maximum or any(
            character in normalized for character in "\r\n"
        ):
            raise MpesaConfigurationError("invalid_request", f"Enter a valid {field}.")
        return normalized

    @staticmethod
    def _callback_url(environment: str, service_code: str, callback_type: str, token: str) -> str:
        base_url = os.getenv(
            "PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke"
        ).strip().rstrip("/")
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise MpesaConfigurationError(
                "callback_url_not_configured",
                "The secure M-Pesa callback URL is not available.",
                503,
            )
        return (
            f"{base_url}/webhook/mpesa/{environment}/{service_code.lower()}"
            f"/{callback_type}?token={token}"
        )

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
    def _command(service_code: str, configuration: dict[str, Any]) -> str:
        default = {
            "B2C": "BusinessPayment",
            "B2B": "BusinessPayBill",
            "REVERSAL": "TransactionReversal",
        }[service_code]
        command = str(configuration.get("commandId") or default)
        if command not in _COMMANDS[service_code]:
            raise MpesaConfigurationError(
                "invalid_configuration", "The saved M-Pesa command is not supported.", 409
            )
        return command

    def initiate(
        self,
        tenant_id: str,
        organization_id: str,
        integration_id: str,
        service_code: str,
        *,
        amount: object,
        idempotency_key: object,
        confirmed: object,
        party_b: object = None,
        original_transaction_id: object = None,
        account_reference: object = "",
        remarks: object = "PesaGuard transaction",
        occasion: object = "",
    ) -> dict[str, Any]:
        require_mpesa_initiation()
        if service_code not in _COMMANDS:
            raise MpesaConfigurationError("invalid_request", "Choose a supported M-Pesa service.")
        if confirmed is not True:
            raise MpesaConfigurationError(
                "confirmation_required",
                "Confirm this financial operation before submitting it.",
            )
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise MpesaConfigurationError("invalid_request", "A valid idempotency key is required.")
        normalized_amount = self._normalize_amount(amount)
        normalized_phone = (
            self._normalize_phone(party_b) if service_code == "B2C" else None
        )
        normalized_party = (
            normalized_phone
            if service_code == "B2C"
            else self._text(party_b, "business shortcode", 12, required=True)
            if service_code == "B2B"
            else None
        )
        if service_code == "B2B" and not _SHORTCODE.fullmatch(normalized_party or ""):
            raise MpesaConfigurationError("invalid_request", "Enter a valid business shortcode.")
        original_id = None
        if service_code == "REVERSAL":
            original_id = self._text(
                original_transaction_id, "original transaction reference", 32, required=True
            )
            if not _TRANSACTION_ID.fullmatch(original_id):
                raise MpesaConfigurationError(
                    "invalid_request", "Enter a valid original M-Pesa transaction reference."
                )
        reference = self._text(
            account_reference,
            "account reference",
            12,
            required=service_code == "B2B",
        )
        normalized_remarks = self._text(remarks, "remarks", 100, required=True)
        normalized_occasion = self._text(occasion, "occasion", 100, required=False)
        party_digest = self.configuration_service.fingerprint(
            normalized_party, purpose=f"{service_code.lower()}-party"
        ) if normalized_party else None
        party_masked = f"••••{normalized_party[-4:]}" if normalized_party else None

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
                service_code=service_code,
            ).with_for_update().one_or_none()
            provider = session.query(PaymentProvider).filter_by(
                id=integration.provider_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_type="mpesa",
                status="active",
                connection_status="connected",
            ).one_or_none()
            if (
                service is None
                or service.requirement_status != "DETECTED"
                or service.configuration_status != "CONFIGURED"
                or provider is None
            ):
                raise MpesaConfigurationError(
                    "service_not_ready",
                    "Complete and verify the M-Pesa service configuration before submitting.",
                    409,
                )
            existing = session.query(MpesaOperationCorrelation).filter_by(
                organization_id=organization_id,
                integration_id=integration_id,
                service_code=service_code,
                idempotency_key=idempotency_key,
            ).with_for_update().one_or_none()
            if existing is not None:
                if (
                    existing.amount != normalized_amount
                    or existing.party_digest != party_digest
                    or existing.original_transaction_id != original_id
                ):
                    raise MpesaConfigurationError(
                        "idempotency_conflict",
                        "This request key was already used with different details.",
                        409,
                    )
                return self._public_result(existing)

            if service_code == "REVERSAL":
                self._reserve_reversal_amount(
                    session,
                    tenant_id,
                    organization_id,
                    integration,
                    original_id or "",
                    normalized_amount,
                )

            command = self._command(service_code, dict(service.service_configuration or {}))
            callback_token = secrets.token_urlsafe(32)
            record = MpesaOperationCorrelation(
                id=f"mpesa_op_{secrets.token_hex(16)}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                service_code=service_code,
                environment=integration.environment,
                idempotency_key=idempotency_key,
                callback_token_digest=hashlib.sha256(callback_token.encode("ascii")).hexdigest(),
                amount=normalized_amount,
                party_digest=party_digest,
                party_masked=party_masked,
                original_transaction_id=original_id,
                state="DISPATCHING",
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
            session.add(record)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                existing = session.query(MpesaOperationCorrelation).filter_by(
                    organization_id=organization_id,
                    integration_id=integration_id,
                    service_code=service_code,
                    idempotency_key=idempotency_key,
                ).one_or_none()
                if existing is not None:
                    return self._public_result(existing)
                raise MpesaConfigurationError(
                    "request_could_not_be_started",
                    "The M-Pesa request could not be started. Retry with a new request key.",
                    409,
                ) from None
            correlation_id = record.id
            shortcode = integration.shortcode
            environment = integration.environment
            account_type = integration.account_type
        finally:
            session.close()

        host = "sandbox.safaricom.co.ke" if environment == "sandbox" else "api.safaricom.co.ke"
        try:
            with self.configuration_service.outbound_configuration(
                tenant_id,
                account_type,
                environment,
                organization_id=organization_id,
                service_code=service_code,
            ) as credentials:
                initiator_name = credentials.get("initiator_name", "").strip()
                security_credential = credentials.get("security_credential", "").strip()
                if not initiator_name or not security_credential:
                    raise MpesaConfigurationError(
                        "service_not_ready",
                        "Add the Daraja initiator name and security credential before submitting.",
                        409,
                    )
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
                result_url = self._callback_url(
                    environment, service_code, "result", callback_token
                )
                timeout_url = self._callback_url(
                    environment, service_code, "timeout", callback_token
                )
                request_body = self._request_body(
                    service_code,
                    command,
                    shortcode,
                    normalized_amount,
                    normalized_party,
                    original_id,
                    reference,
                    normalized_remarks,
                    normalized_occasion,
                    initiator_name,
                    security_credential,
                    result_url,
                    timeout_url,
                )
                daraja_request = Request(
                    f"https://{host}{_ENDPOINTS[service_code]}",
                    data=json.dumps(request_body).encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                    method="POST",
                )
                response = json.loads(self.request_url(daraja_request, 15).decode("utf-8"))
                originator_id = response.get("OriginatorConversationID") if isinstance(response, dict) else None
                conversation_id = response.get("ConversationID") if isinstance(response, dict) else None
                if (
                    not isinstance(response, dict)
                    or str(response.get("ResponseCode")) != "0"
                    or not isinstance(originator_id, str)
                    or not originator_id.strip()
                    or not isinstance(conversation_id, str)
                    or not conversation_id.strip()
                ):
                    raise ValueError("invalid operation response")
                del access_token
                token_payload.clear()
        except MpesaConfigurationError:
            self._mark_dispatch_failed(correlation_id)
            raise
        except (
            HTTPError,
            URLError,
            TimeoutError,
            OSError,
            ValueError,
            TypeError,
            LookupError,
            json.JSONDecodeError,
        ):
            self._mark_dispatch_failed(correlation_id)
            raise MpesaConfigurationError(
                "daraja_request_failed",
                "The M-Pesa request could not be sent. Check the connection and retry.",
                502,
            ) from None

        session = self.session_factory()
        try:
            correlation = session.query(MpesaOperationCorrelation).filter_by(
                id=correlation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                environment=environment,
                service_code=service_code,
            ).with_for_update().one_or_none()
            if correlation is None:
                raise MpesaConfigurationError(
                    "request_could_not_be_saved", "The M-Pesa request could not be saved.", 503
                )
            correlation.originator_conversation_id = originator_id.strip()
            correlation.conversation_id = conversation_id.strip()
            correlation.state = "PENDING"
            correlation.updated_at = datetime.now(timezone.utc)
            session.commit()
            return self._public_result(correlation)
        except IntegrityError:
            session.rollback()
            self._mark_dispatch_failed(correlation_id)
            raise MpesaConfigurationError(
                "request_correlation_conflict",
                "The M-Pesa request could not be safely correlated.",
                502,
            ) from None
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()

    @staticmethod
    def _request_body(
        service_code: str,
        command: str,
        shortcode: str,
        amount: Decimal,
        party_b: str | None,
        original_transaction_id: str | None,
        account_reference: str,
        remarks: str,
        occasion: str,
        initiator_name: str,
        security_credential: str,
        result_url: str,
        timeout_url: str,
    ) -> dict[str, Any]:
        if service_code == "B2C":
            return {
                "InitiatorName": initiator_name,
                "SecurityCredential": security_credential,
                "CommandID": command,
                "Amount": int(amount),
                "PartyA": shortcode,
                "PartyB": party_b,
                "Remarks": remarks,
                "QueueTimeOutURL": timeout_url,
                "ResultURL": result_url,
                "Occasion": occasion,
            }
        if service_code == "B2B":
            receiver_type = "4" if command == "BusinessBuyGoods" else "2"
            return {
                "Initiator": initiator_name,
                "SecurityCredential": security_credential,
                "CommandID": command,
                "SenderIdentifierType": "4",
                "RecieverIdentifierType": receiver_type,
                "Amount": int(amount),
                "PartyA": shortcode,
                "PartyB": party_b,
                "AccountReference": account_reference,
                "Remarks": remarks,
                "QueueTimeOutURL": timeout_url,
                "ResultURL": result_url,
            }
        return {
            "Initiator": initiator_name,
            "SecurityCredential": security_credential,
            "CommandID": "TransactionReversal",
            "TransactionID": original_transaction_id,
            "Amount": int(amount),
            "ReceiverParty": shortcode,
            "RecieverIdentifierType": "11",
            "ResultURL": result_url,
            "QueueTimeOutURL": timeout_url,
            "Remarks": remarks,
            "Occasion": occasion,
        }

    def _reserve_reversal_amount(
        self,
        session: Session,
        tenant_id: str,
        organization_id: str,
        integration: MpesaIntegration,
        original_transaction_id: str,
        amount: Decimal,
    ) -> None:
        original = session.query(Transaction).filter_by(
            tenant_id=tenant_id,
            provider="mpesa",
            provider_account_id=integration.shortcode,
            trans_id=original_transaction_id,
        ).with_for_update().one_or_none()
        if original is None:
            raise MpesaConfigurationError(
                "original_transaction_not_found",
                "The original transaction is not available for this M-Pesa account.",
                404,
            )
        if (
            original.currency != "KES"
            or original.status in {"FAILED", "REJECTED"}
            or original.lifecycle_stage == "QUARANTINED"
        ):
            raise MpesaConfigurationError(
                "original_transaction_not_reversible",
                "The original transaction is not eligible for reversal.",
                409,
            )

        prior_correlations = session.query(MpesaOperationCorrelation).filter(
            MpesaOperationCorrelation.organization_id == organization_id,
            MpesaOperationCorrelation.integration_id == integration.id,
            MpesaOperationCorrelation.service_code == "REVERSAL",
            MpesaOperationCorrelation.original_transaction_id == original_transaction_id,
            MpesaOperationCorrelation.state.in_(
                {
                    "DISPATCHING",
                    "PENDING",
                    "TIMED_OUT",
                    "DISPATCH_FAILED",
                    "REVIEW_REQUIRED",
                }
            ),
        ).all()
        reserved_amount = sum(
            (Decimal(record.amount) for record in prior_correlations),
            Decimal("0"),
        )
        persisted_reversals = session.query(Transaction).filter(
            Transaction.tenant_id == tenant_id,
            Transaction.provider == "mpesa",
            Transaction.provider_account_id == integration.shortcode,
            Transaction.raw_payload["OriginalTransID"].as_string() == original_transaction_id,
            Transaction.raw_payload["TransactionType"].as_string() == "REVERSAL",
        ).all()
        already_reversed = sum(
            (Decimal(row.trans_amount) for row in persisted_reversals),
            Decimal("0"),
        )
        if already_reversed + reserved_amount + amount > Decimal(original.trans_amount):
            raise MpesaConfigurationError(
                "reversal_amount_exceeds_original",
                "The requested reversal exceeds the remaining amount on the original transaction.",
                409,
            )

    def _mark_dispatch_failed(self, correlation_id: str) -> None:
        session = self.session_factory()
        try:
            correlation = session.query(MpesaOperationCorrelation).filter_by(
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
            ).astimezone(timezone.utc)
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
            or service_code not in _COMMANDS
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

            now = datetime.now(timezone.utc)
            if callback_type == "timeout":
                correlation.callback_payload_digest = payload_digest
                correlation.callback_received_at = now
                correlation.updated_at = now
                correlation.state = "TIMED_OUT"
                self._record_callback_state(
                    session, correlation, service_code, now, success=False,
                    callback_type="timeout",
                )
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
                self._record_callback_state(
                    session, correlation, service_code, now, success=False,
                    callback_type="result",
                )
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
                callback_amount = Decimal("-1")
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
            self._record_callback_state(
                session, correlation, service_code, now, success=True,
                callback_type="result",
            )
            session.commit()
            return {"ResultCode": 0, "ResultDesc": "Accepted"}, 200
        except SQLAlchemyError:
            session.rollback()
            raise
        finally:
            session.close()

    @staticmethod
    def _record_callback_state(
        session: Session,
        correlation: MpesaOperationCorrelation,
        service_code: str,
        now: datetime,
        *,
        success: bool,
        callback_type: str,
    ) -> None:
        service = session.query(MpesaServiceConfiguration).filter_by(
            tenant_id=correlation.tenant_id,
            organization_id=correlation.organization_id,
            integration_id=correlation.integration_id,
            service_code=service_code,
        ).with_for_update().one_or_none()
        callback = session.query(MpesaCallbackEndpoint).filter_by(
            tenant_id=correlation.tenant_id,
            organization_id=correlation.organization_id,
            integration_id=correlation.integration_id,
            service_code=service_code,
            callback_type=callback_type,
        ).with_for_update().one_or_none()
        if service is None or callback is None:
            raise SQLAlchemyError("M-Pesa callback configuration is unavailable")
        service.callback_status = "received"
        service.last_callback_at = now
        service.updated_at = now
        callback.status = "received"
        callback.last_received_at = now
        callback.last_error_code = None
        callback.updated_at = now
        if success:
            service.configuration_status = "CONFIGURED"
            service.authorization_status = "VERIFIED"
            service.verification_status = "VERIFIED"
            service.operational_status = "ENABLED"
            service.enabled = True
            service.last_verified_at = now
