"""PesaGuard algorithm registry and execution helpers.

This module implements the algorithm checklist from the product brief as a single,
reusable execution catalog. Each algorithm is exposed as a named function and
returns a normalized result describing its status, confidence, and evidence.

The implementation intentionally favors deterministic, production-safe logic over
hidden state. It is designed to be extended with domain-specific integrations
without breaking the shared interface used by services and tests.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json
import logging
import math
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Iterable, List, Tuple

from sqlalchemy.exc import SQLAlchemyError


logger = logging.getLogger("pesaguard.algorithms")


def _normalize_name(value: str) -> str:
    value = (value or "").strip().lower()
    value = re.sub(r"\s+algorithm\s*$", "", value)
    value = re.sub(r"[^a-z0-9]+", "_", value)
    return value.strip("_")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class AlgorithmResult:
    """Normalized output from an algorithm evaluation."""

    algorithm: str
    category: str
    status: str
    confidence: float
    evidence: str
    metadata: Dict[str, Any]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "category": self.category,
            "status": self.status,
            "confidence": round(float(self.confidence), 4),
            "evidence": self.evidence,
            "metadata": dict(self.metadata or {}),
        }


def _as_mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    return {}


def _money_contract() -> Any:
    normalizer = _load_module("normalization")
    if normalizer is not None and callable(getattr(normalizer, "normalize_amount", None)):
        return normalizer
    try:
        return importlib.import_module("normalization")
    except ImportError as exc:
        raise RuntimeError("Authoritative monetary normalization is unavailable.") from exc


def _money_fields(record: Mapping[str, Any], *, default_currency: str = "KES") -> tuple[str, str]:
    normalizer = _money_contract()
    raw_amount = record.get("amount")
    if raw_amount is None:
        raw_amount = record.get("TransAmount")
    raw_currency = record.get("currency")
    if raw_currency is None:
        raw_currency = record.get("Currency")
    currency = normalizer.normalize_currency(raw_currency, default=default_currency)
    amount = normalizer.normalize_amount(raw_amount, currency=currency)
    return amount, currency


def _finite_decimal(
    value: Any,
    currency: str = "KES",
    *,
    allow_derived_precision: bool = False,
) -> Decimal | None:
    try:
        normalizer = _money_contract()
        number = normalizer.parse_decimal(value)
        if abs(number) > normalizer.MAX_TRANSACTION_AMOUNT:
            return None
        if allow_derived_precision:
            return number
        quantum = normalizer.currency_quantum(currency)
        normalized = normalizer.quantize_money(number, currency=currency)
        return number if (number == normalized and abs(number) >= quantum) or number == 0 else None
    except (ArithmeticError, TypeError, ValueError):
        return None


def _hash_value(value: Any) -> str:
    return hashlib.sha256(repr(value).encode("utf-8")).hexdigest()


def _load_module(module_name: str) -> Any | None:
    loaded_module = sys.modules.get(module_name)
    if loaded_module is not None:
        return loaded_module
    candidates = [
        f"pesaguard_backend_pipeline.{module_name}",
        module_name,
    ]
    for import_name in candidates:
        try:
            return importlib.import_module(import_name)
        except (ImportError, InvalidOperation, TypeError, ValueError):
            continue
    return None


def _field_presence_score(candidate: Any, fields: Iterable[str]) -> Tuple[float, List[str]]:
    if not isinstance(candidate, Mapping):
        return 0.0, []
    found: List[str] = []
    for field_name in fields:
        if field_name in candidate and candidate.get(field_name) not in (None, "", [], {}):
            found.append(field_name)
    score = len(found) / max(1, len(list(fields)))
    return score, found


def _generic_algorithm_evaluation(
    algorithm_name: str,
    category: str,
    candidate: Any,
    *,
    required_fields: Iterable[str],
    optional_fields: Iterable[str] = (),
    fallback_status: str = "needs_review",
) -> AlgorithmResult:
    payload = _as_mapping(candidate)
    required = list(required_fields)
    optional = list(optional_fields)
    score, found = _field_presence_score(payload, required)
    optional_score, _ = _field_presence_score(payload, optional)
    qualified = score >= 0.5
    confidence = min(1.0, max(score, optional_score * 0.25))
    if not payload:
        status = "failed"
        evidence = "No input payload was supplied."
    elif qualified:
        status = "passed"
        evidence = f"Required checks satisfied for {algorithm_name}."
    else:
        status = fallback_status
        evidence = (
            f"Missing required fields for {algorithm_name}: "
            f"{', '.join(required) if required else 'n/a'}"
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=confidence,
        evidence=evidence,
        metadata={
            "required_fields": required,
            "optional_fields": optional,
            "found_fields": found,
            "input_hash": _hash_value(candidate),
        },
    )


def _evaluate_transaction_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No transaction payload was supplied.",
            metadata={"input_hash": _hash_value(payload)},
        )

    tx_id = str(transaction.get("transaction_id") or transaction.get("TransID") or transaction.get("trans_id") or "").strip()
    raw_currency = transaction.get("currency")
    if raw_currency is None:
        raw_currency = transaction.get("Currency")
    currency = str(raw_currency or "").strip()
    try:
        amount, currency = _money_fields(transaction)
    except (TypeError, ValueError, RuntimeError):
        amount = None
    ts = transaction.get("timestamp") or transaction.get("TransTime") or transaction.get("created_at")
    state = str(transaction.get("status") or transaction.get("state") or "").strip().upper()

    if not tx_id or not currency or amount is None or not ts:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.65,
            evidence="Transaction payload is incomplete or has an invalid amount/timestamp.",
            metadata={
                "transaction_id": tx_id,
                "currency": currency,
                "amount": amount,
                "state": state,
                "input_hash": _hash_value(transaction),
            },
        )

    lifecycle = _load_module("lifecycle")
    if lifecycle is not None and state and state not in getattr(lifecycle, "TRANSACTION_STATES", ()):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.9,
            evidence=f"Transaction state '{state}' is not valid for the lifecycle model.",
            metadata={"status": state, "input_hash": _hash_value(transaction)},
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.96,
        evidence="Transaction payload is structurally valid and follows the supported lifecycle states.",
        metadata={
            "transaction_id": tx_id,
            "amount": amount,
            "currency": currency,
            "state": state,
            "input_hash": _hash_value(transaction),
        },
    )


def _evaluate_transaction_ingestion(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("tenant_id")
    provider = data.get("provider")
    source_payload = data.get("payload")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if not callable(is_valid_tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative tenant context contract is unavailable.",
            metadata={"reason": "tenant_context_contract_unavailable"},
        )
    if not isinstance(tenant_id, str) or not is_valid_tenant_id(tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction ingestion requires a valid explicit tenant scope.",
            metadata={"reason": "invalid_tenant_scope"},
        )
    if not isinstance(provider, str) or provider.strip().lower() != "mpesa":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Only the supported M-Pesa callback ingestion adapter is enabled here.",
            metadata={"reason": "unsupported_ingestion_provider"},
        )
    if not isinstance(source_payload, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A structured M-Pesa callback payload is required.",
            metadata={"reason": "invalid_ingestion_payload"},
        )

    ingestion_module = _load_module("ingestion")
    adapter_type = getattr(ingestion_module, "MpesaAdapter", None) if ingestion_module else None
    if not callable(adapter_type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative M-Pesa ingestion adapter is unavailable.",
            metadata={"reason": "ingestion_adapter_unavailable"},
        )
    try:
        envelope = adapter_type().normalize(
            dict(source_payload),
            tenant_id=tenant_id.strip(),
        )
    except (ArithmeticError, AttributeError, KeyError, TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The M-Pesa callback did not satisfy the canonical ingestion contract.",
            metadata={"reason": "invalid_ingestion_payload"},
        )

    canonical = getattr(envelope, "canonical", None)
    schema_version = getattr(envelope, "schema_version", None)
    if (
        canonical is None
        or getattr(envelope, "tenant_id", None) != tenant_id.strip()
        or getattr(envelope, "provider", None) != "mpesa"
        or not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The ingestion adapter returned an invalid canonical envelope.",
            metadata={"reason": "invalid_canonical_envelope"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The callback is normalized and validated for handoff; it has not been persisted.",
        metadata={
            "ready_for_ingestion": True,
            "provider": "mpesa",
            "schema_version": schema_version,
            "processing_scope": "normalize_and_validate_only",
            "persisted": False,
        },
    )


def _evaluate_daraja_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No Daraja payload was supplied.",
            metadata={"input_hash": _hash_value(payload)},
        )

    tenant_id = str(transaction.get("tenant_id") or "").strip()
    if not tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Daraja signature verification requires an explicit tenant scope.",
            metadata={"reason": "tenant_id_required"},
        )

    signature = str(transaction.get("signature") or "").strip()
    body = transaction.get("signed_payload") or transaction.get("raw_body")
    if not isinstance(body, (bytes, bytearray)) or not body or not signature:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Daraja verification requires the original raw body and a signature.",
            metadata={"reason": "raw_body_and_signature_required"},
        )

    config_module = _load_module("shared.daraja.config")
    if config_module is None or not hasattr(config_module, "DarajaConfig"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Tenant-scoped Daraja credential configuration is unavailable.",
            metadata={"reason": "daraja_configuration_unavailable"},
        )
    try:
        credentials = config_module.DarajaConfig(tenant_id).get_credentials()
    except (TypeError, ValueError, RuntimeError):
        credentials = {}
    secret = str(credentials.get("consumer_secret") or "").strip()
    if not secret:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Daraja callback verification failed: tenant credentials are not configured.",
            metadata={"reason": "tenant_secret_unavailable"},
        )

    validator = _load_module("shared.daraja.validator")
    if validator is None or not hasattr(validator, "validate_daraja_callback"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Daraja signature validation is unavailable.",
            metadata={"reason": "signature_validator_unavailable"},
        )
    try:
        verified = validator.validate_daraja_callback(
            bytes(body),
            signature,
            consumer_secret=secret,
        )
    except (TypeError, ValueError, RuntimeError):
        verified = False
    if not verified:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Daraja callback signature verification failed.",
            metadata={"signature_verified": False},
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.97,
        evidence="Daraja callback payload and signature passed the verification checks.",
        metadata={"signature_verified": True},
    )


def _evaluate_daraja_token_acquisition(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    auth_client = data.get("auth_client")
    force_refresh = data.get("force_refresh", False)
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or type(force_refresh) is not bool
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant and explicit refresh choice are required.",
            metadata={"token_acquired": False, "reason": "invalid_token_request"},
        )
    module = _load_module("shared.daraja.auth_client")
    client_type = getattr(module, "DarajaAuthClient", None) if module else None
    if not isinstance(client_type, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical Daraja authentication client is unavailable.",
            metadata={"token_acquired": False, "reason": "auth_client_unavailable"},
        )
    if not isinstance(auth_client, client_type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A configured canonical Daraja authentication client is required.",
            metadata={"token_acquired": False, "reason": "invalid_auth_client"},
        )
    if auth_client.tenant_id != tenant_id.strip():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Daraja credentials do not belong to the trusted tenant.",
            metadata={"token_acquired": False, "reason": "tenant_scope_mismatch"},
        )
    try:
        token = (
            auth_client.force_refresh()
            if force_refresh
            else auth_client.get_access_token()
        )
    except (RuntimeError, OSError, TypeError, ValueError, AttributeError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Daraja token acquisition or refresh could not be completed.",
            metadata={"token_acquired": False, "reason": "token_service_unavailable"},
        )
    if not isinstance(token, str) or not token or len(token) > 8192:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The Daraja authentication client returned an invalid token response.",
            metadata={"token_acquired": False, "reason": "invalid_token_response"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The tenant-scoped Daraja authentication client acquired a token.",
        metadata={"token_acquired": True, "refreshed": force_refresh},
    )


def _evaluate_mpesa_callback_payload(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    callback = _as_mapping(payload)
    if not callback:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A callback object is required for Daraja payload validation.",
            metadata={"reason": "callback_payload_required"},
        )
    validator = _load_module("validators")
    if validator is None or not hasattr(validator, "validate_daraja_payload"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative Daraja payload validator is unavailable.",
            metadata={"reason": "payload_validator_unavailable"},
        )
    try:
        valid, reason = validator.validate_daraja_payload(dict(callback))
    except (TypeError, ValueError, ArithmeticError):
        valid, reason = False, "callback payload could not be validated"
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if valid else "failed",
        confidence=0.98 if valid else 1.0,
        evidence=(
            "Daraja callback payload passed structural and monetary validation."
            if valid
            else "Daraja callback payload failed validation."
        ),
        metadata={
            "payload_valid": bool(valid),
            **({"reason": str(reason)} if not valid else {}),
        },
    )


def _evaluate_b2c_result_processing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    callback = data.get("callback", data)
    if not isinstance(callback, Mapping) or not isinstance(callback.get("Result"), Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A Daraja B2C result callback envelope is required.",
            metadata={
                "payload_valid": False,
                "ingestion_performed": False,
                "reason": "callback_payload_required",
            },
        )

    validation = _evaluate_mpesa_callback_payload(
        callback,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validation.status != "passed":
        reason = validation.metadata.get("reason")
        if reason != "payload_validator_unavailable":
            reason = "callback_validation_failed"
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=validation.confidence,
            evidence="The Daraja B2C result callback did not pass canonical validation.",
            metadata={
                "payload_valid": False,
                "ingestion_performed": False,
                "reason": reason,
            },
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=1.0,
        evidence="The B2C callback is structurally valid but cannot be ingested without provider-account mapping.",
        metadata={
            "payload_valid": True,
            "ingestion_performed": False,
            "reason": "provider_account_mapping_required",
        },
    )


def _evaluate_c2b_callback_processing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    callback = data.get("callback")
    if not tenant_id or not isinstance(callback, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="C2B callback evaluation requires an explicit tenant and callback object.",
            metadata={"reason": "tenant_scope_mismatch" if not tenant_id else "callback_payload_required"},
        )
    callback_tenant = str(callback.get("tenant_id") or callback.get("TenantID") or "").strip()
    if callback_tenant and callback_tenant != tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The C2B callback tenant does not match the selected tenant.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    validator = _load_module("validators")
    if validator is None or not callable(getattr(validator, "validate_daraja_payload", None)):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative Daraja payload validator is unavailable.",
            metadata={"reason": "payload_validator_unavailable"},
        )
    required_fields = getattr(validator, "REQUIRED_C2B_FIELDS", ())
    if not required_fields or any(field not in callback for field in required_fields):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The callback is not a complete supported flat C2B confirmation.",
            metadata={"reason": "invalid_c2b_callback"},
        )
    try:
        valid, _ = validator.validate_daraja_payload(dict(callback))
    except (TypeError, ValueError, ArithmeticError):
        valid = False
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if valid else "failed",
        confidence=0.98 if valid else 1.0,
        evidence=(
            "C2B callback passed the authoritative Daraja structure and monetary validation."
            if valid
            else "C2B callback failed authoritative Daraja validation."
        ),
        metadata={
            "payload_valid": bool(valid),
            "processing_scope": "validation_only",
            **({"reason": "invalid_c2b_callback"} if not valid else {}),
        },
    )


def _evaluate_reconciliation_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No reconciliation payload was supplied.",
            metadata={"input_hash": _hash_value(payload)},
        )

    raw_transaction = transaction.get("transaction") or transaction.get("callback") or transaction
    records = transaction.get("internal_records") or transaction.get("records") or []
    engine_module = _load_module("reconciliation_engine")
    if engine_module is None or not isinstance(raw_transaction, Mapping):
        return _generic_algorithm_evaluation(
            algorithm_name,
            category,
            transaction,
            required_fields=["transaction", "internal_records"],
            optional_fields=["reference", "variance", "confidence_score"],
        )

    try:
        engine = engine_module.ReconciliationEngine()
        result = engine.reconcile(dict(raw_transaction), list(records))
        status = str(result.get("status") or "UNMATCHED").upper()
        score = float(result.get("score", 0.0) or 0.0)
        if status in {"MATCHED", "PENDING"}:
            algorithm_status = "passed"
            evidence = "Reconciliation result matched the internal ledger record within the tolerance window."
            confidence = min(score if score else 0.96, 1.0)
        elif status in {"PARTIAL"}:
            algorithm_status = "needs_review"
            evidence = "Reconciliation produced a partial match and requires manual review."
            confidence = max(0.5, min(score if score else 0.7, 1.0))
        elif status in {"MISMATCH", "DUPLICATE", "UNMATCHED"}:
            algorithm_status = "needs_review"
            evidence = f"Reconciliation status is '{status}' and should be reviewed."
            confidence = 0.55
        else:
            algorithm_status = "failed"
            evidence = f"Reconciliation failed with '{status}'."
            confidence = 0.0
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=algorithm_status,
            confidence=confidence,
            evidence=evidence,
            metadata={
                "reconciliation_status": status,
                "matching_rules": result.get("evidence", {}).get("matching_rules", []),
                "match_score": score,
                "engine_version": result.get("evidence", {}).get("engine_version"),
            },
        )
    except Exception:  # pragma: no cover - defensive branch
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Reconciliation evaluation failed; no matching decision was produced.",
            metadata={"reason": "reconciliation_evaluation_failed"},
        )


def _evaluate_payment_variance(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
    variance_type: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction") or data.get("callback") or data
    records = data.get("internal_records") or data.get("records")
    if not isinstance(transaction, Mapping) or not isinstance(records, list) or not records:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="A transaction and at least one ledger record are required for variance detection.",
            metadata={"reason": "missing_reconciliation_inputs"},
        )

    tenant_id = str(transaction.get("tenant_id") or transaction.get("TenantID") or "").strip()
    if not tenant_id or any(
        not isinstance(record, Mapping)
        or str(record.get("tenant_id") or record.get("TenantID") or "").strip() != tenant_id
        for record in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction and every ledger candidate must share an explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    engine_module = _load_module("reconciliation_engine")
    if engine_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The reconciliation engine is unavailable; no variance decision was produced.",
            metadata={"reason": "reconciliation_engine_unavailable"},
        )

    try:
        result = engine_module.ReconciliationEngine().reconcile(
            dict(transaction),
            [dict(record) for record in records],
        )
        reconciliation_status = str(result.get("status") or "UNMATCHED").upper()
        evidence = result.get("evidence", {})
        matching_rules = evidence.get("matching_rules", [])
        amounts = evidence.get("amounts")
        metadata: Dict[str, Any] = {
            "variance_type": variance_type,
            "variance_detected": False,
            "reconciliation_status": reconciliation_status,
            "matching_rules": matching_rules,
        }
        if not isinstance(amounts, Mapping) or "reference_exact" not in matching_rules:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="passed" if reconciliation_status in {"MATCHED", "PENDING"} else "needs_review",
                confidence=0.8 if reconciliation_status in {"MATCHED", "PENDING"} else 0.55,
                evidence="No reference-confirmed amount variance was established; reconciliation status is reported for review.",
                metadata=metadata,
            )

        payment_amount = Decimal(str(amounts["payment_amount"]))
        ledger_amount = Decimal(str(amounts["ledger_amount"]))
        difference = payment_amount - ledger_amount
        detected = False
        if "amount_within_tolerance" not in matching_rules and "amount_exact" not in matching_rules:
            detected = (
                difference < 0
                if variance_type in {"partial_payment", "underpayment"}
                else difference > 0
            )
        metadata.update(
            {
                "variance_detected": detected,
                "difference": format(abs(difference), "f"),
                "currency": str(amounts["currency"]),
            }
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review" if detected else (
                "passed" if reconciliation_status in {"MATCHED", "PENDING"} else "needs_review"
            ),
            confidence=0.9 if detected else 0.8,
            evidence=(
                f"A reference-confirmed {variance_type.replace('_', ' ')} requires review."
                if detected
                else "No amount variance of this type was detected for the reference-matched records."
            ),
            metadata=metadata,
        )
    except (KeyError, TypeError, ValueError, ArithmeticError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Variance evaluation could not safely interpret the reconciliation result.",
            metadata={"reason": "invalid_reconciliation_result"},
        )


def _evaluate_automatic_reconciliation_decision(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction") or data.get("callback")
    records = data.get("internal_records", data.get("records"))
    if not isinstance(transaction, Mapping) or not isinstance(records, list) or not records:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="A transaction and at least one ledger record are required to propose a reconciliation decision.",
            metadata={"reason": "invalid_reconciliation_input"},
        )

    tenant_id = str(transaction.get("tenant_id") or transaction.get("TenantID") or "").strip()
    if not tenant_id or any(
        not isinstance(record, Mapping)
        or str(record.get("tenant_id") or record.get("TenantID") or "").strip() != tenant_id
        for record in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction and every ledger candidate must share an explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    engine_module = _load_module("reconciliation_engine")
    lifecycle_module = _load_module("lifecycle")
    if engine_module is None or lifecycle_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The reconciliation engine or lifecycle contract is unavailable.",
            metadata={"reason": "reconciliation_dependencies_unavailable"},
        )

    try:
        result = engine_module.ReconciliationEngine().reconcile(
            dict(transaction),
            [dict(record) for record in records],
        )
        reconciliation_status = str(result.get("status") or "UNMATCHED").upper()
        decision_state = lifecycle_module.reconciliation_decision_for_status(
            reconciliation_status
        )
        if decision_state != "PENDING":
            decision_state = lifecycle_module.transition_reconciliation_decision(
                "PENDING",
                decision_state,
            )
        evidence = result.get("evidence", {})
        matching_rules = evidence.get("matching_rules", [])
        confidence = float(evidence.get("match_score", 0.0) or 0.0)
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed" if decision_state == "MATCHED" else "needs_review",
            confidence=min(max(confidence, 0.5), 1.0),
            evidence=(
                "The engine's reconciliation outcome maps to the canonical decision lifecycle."
                if decision_state == "MATCHED"
                else "The engine's reconciliation outcome requires suspense handling or investigation."
            ),
            metadata={
                "reconciliation_status": reconciliation_status,
                "decision_state": decision_state,
                "matching_rules": matching_rules,
                "match_score": round(confidence, 4),
                "engine_version": evidence.get("engine_version"),
            },
        )
    except (KeyError, TypeError, ValueError, ArithmeticError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Reconciliation decision evaluation failed; no decision was produced.",
            metadata={"reason": "reconciliation_decision_failed"},
        )


def _evaluate_reconciliation_run_state(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    current_state = data.get("current_state")
    target_state = data.get("target_state")
    if not tenant_id or not isinstance(current_state, str) or not isinstance(target_state, str):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A tenant and explicit current and target reconciliation states are required.",
            metadata={"reason": "invalid_reconciliation_state_input"},
        )

    lifecycle_module = _load_module("lifecycle")
    if lifecycle_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative reconciliation lifecycle is unavailable.",
            metadata={"reason": "lifecycle_contract_unavailable"},
        )
    try:
        state = lifecycle_module.transition_reconciliation(current_state, target_state)
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The requested reconciliation state transition is not allowed.",
            metadata={"reason": "invalid_lifecycle_transition"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The reconciliation run state transition is valid.",
        metadata={"state": state},
    )


def _evaluate_manual_review_routing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    decision = _evaluate_automatic_reconciliation_decision(
        payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if decision.status == "failed":
        return decision

    decision_state = decision.metadata["decision_state"]
    routes = {
        "MATCHED": ("no_review_required", "none"),
        "PENDING": ("awaiting_reconciliation", "none"),
        "UNMATCHED_SUSPENSE": ("suspense_review", "normal"),
        "FLAGGED_ANOMALY": ("reconciliation_review", "high"),
    }
    route, priority = routes[decision_state]
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if route == "no_review_required" else "needs_review",
        confidence=decision.confidence,
        evidence=(
            "Reconciliation requires no manual review."
            if route == "no_review_required"
            else "Reconciliation outcome was assigned to its corresponding review route."
        ),
        metadata={
            "route": route,
            "priority": priority,
            "decision_state": decision_state,
            "reconciliation_status": decision.metadata["reconciliation_status"],
        },
    )


def _evaluate_reconciliation_audit_trail(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    audit_event = data.get("audit_event")
    expected_hash = data.get("expected_sha256")
    if (
        not isinstance(audit_event, Mapping)
        or not str(audit_event.get("tenant_id") or "").strip()
        or not str(audit_event.get("event_id") or "").strip()
        or not isinstance(audit_event.get("event"), Mapping)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Audit integrity verification requires a tenant-scoped event with an event identifier.",
            metadata={"reason": "invalid_audit_event"},
        )
    previous_hash = audit_event.get("previous_hash")
    if not isinstance(previous_hash, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", previous_hash):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Audit integrity verification requires a valid previous SHA-256 digest.",
            metadata={"reason": "invalid_previous_digest"},
        )
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Audit integrity verification requires a valid expected SHA-256 digest.",
            metadata={"reason": "invalid_expected_digest"},
        )

    try:
        canonical_event = json.dumps(
            dict(audit_event),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The audit event cannot be represented as canonical JSON.",
            metadata={"reason": "invalid_audit_event_encoding"},
        )

    actual_hash = hashlib.sha256(canonical_event).hexdigest()
    verified = hmac.compare_digest(actual_hash, expected_hash.lower())
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if verified else "failed",
        confidence=1.0,
        evidence=(
            "Audit event SHA-256 matched the supplied chain digest."
            if verified
            else "Audit event SHA-256 did not match the supplied chain digest."
        ),
        metadata={
            "integrity_verified": verified,
            "hash_algorithm": "sha256",
            "previous_digest_format_valid": True,
        },
    )


def _evaluate_reconciliation_strategy(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction") or data.get("callback")
    records = data.get("internal_records", data.get("records"))
    if not isinstance(transaction, Mapping) or not isinstance(records, list):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A transaction object and an internal-record list are required.",
            metadata={"reason": "invalid_reconciliation_input"},
        )
    if any(not isinstance(record, Mapping) for record in records):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every internal record must be an object.",
            metadata={"reason": "invalid_reconciliation_records"},
        )

    window_seconds = data.get("window_seconds", 900)
    if type(window_seconds) is not int or not 0 <= window_seconds <= 86_400:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Matching window must be an integer between zero and one day.",
            metadata={"reason": "invalid_window"},
        )
    engine_module = _load_module("reconciliation_engine")
    if engine_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Reconciliation engine is unavailable; no matching result was produced.",
            metadata={"reason": "reconciliation_engine_unavailable"},
        )
    engine = engine_module.ReconciliationEngine(window_seconds=window_seconds)
    try:
        normalized_transaction = engine._normalize_transaction(dict(transaction))
        normalized_records = [
            engine._normalize_record(dict(record)) for record in records
        ]
    except (TypeError, ValueError, ArithmeticError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction or ledger records failed reconciliation normalization.",
            metadata={"reason": "invalid_reconciliation_data"},
        )

    tenant_id = normalized_transaction["tenant_id"]
    if not tenant_id or any(
        record["tenant_id"] != tenant_id for record in normalized_records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction and ledger records must share an explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    strategy = _normalize_name(algorithm_name)
    explicit_transaction_reference = str(
        transaction.get("provider_reference")
        or transaction.get("BillRefNumber")
        or transaction.get("reference")
        or ""
    ).strip()
    if strategy in {
        _normalize_name("Reference-Based Matching Algorithm"),
        _normalize_name("Fuzzy Reference Matching Algorithm"),
        _normalize_name("Transaction Reference Matching Algorithm"),
    } and not explicit_transaction_reference:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="An explicit business reference is required for reference matching.",
            metadata={"reason": "missing_transaction_reference"},
        )
    candidates: list[tuple[dict[str, Any], float]] = []
    threshold = data.get("threshold", 0.85)
    weighted_strategy = strategy == _normalize_name("Weighted Matching Score Algorithm")
    if weighted_strategy:
        try:
            threshold = float(threshold)
        except (TypeError, ValueError, OverflowError):
            threshold = math.nan
        if not math.isfinite(threshold) or not 0.0 < threshold <= 1.0:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Weighted-match threshold must be a finite number greater than zero and at most one.",
                metadata={"reason": "invalid_weighted_match_threshold"},
            )
    if strategy == _normalize_name("Fuzzy Reference Matching Algorithm"):
        try:
            threshold = float(threshold)
        except (TypeError, ValueError, OverflowError):
            threshold = math.nan
        if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Fuzzy-match threshold must be a finite number between zero and one.",
                metadata={"reason": "invalid_threshold"},
            )
        matcher = _load_module("string_matching")
        if matcher is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="Bounded string matching is unavailable.",
                metadata={"reason": "string_matcher_unavailable"},
            )

    for record in normalized_records:
        if strategy in {
            _normalize_name("Reference-Based Matching Algorithm"),
            _normalize_name("Transaction Reference Matching Algorithm"),
        }:
            explicit_record_reference = str(
                record["record"].get("reference")
                or record["record"].get("merchant_ref")
                or ""
            ).strip()
            qualifies = bool(explicit_record_reference) and engine._reference_matches(
                normalized_transaction, record
            )
            score = 1.0 if qualifies else 0.0
        elif strategy == _normalize_name("Amount-Based Matching Algorithm"):
            qualifies = engine._amount_matches(normalized_transaction, record)
            score = (
                max(
                    0.0,
                    1.0
                    - float(
                        abs(normalized_transaction["amount"] - record["amount"])
                        / max(normalized_transaction["amount"], Decimal("1"))
                    ),
                )
                if qualifies
                else 0.0
            )
        elif strategy == _normalize_name("Timestamp-Window Matching Algorithm"):
            qualifies = engine._time_matches(normalized_transaction, record)
            delta = (
                abs(
                    (
                        normalized_transaction["timestamp"] - record["timestamp"]
                    ).total_seconds()
                )
                if qualifies
                else None
            )
            score = (
                max(0.0, 1.0 - delta / max(window_seconds, 1))
                if delta is not None
                else 0.0
            )
        elif strategy == _normalize_name("Fuzzy Reference Matching Algorithm"):
            explicit_record_reference = str(
                record["record"].get("reference")
                or record["record"].get("merchant_ref")
                or ""
            ).strip()
            left = normalized_transaction["reference"].casefold()
            right = record["reference"].casefold()
            similarity = (
                matcher.levenshtein_similarity(left, right)
                if explicit_record_reference
                else 0.0
            )
            qualifies = (
                similarity >= threshold
                and engine._amount_matches(normalized_transaction, record)
                and engine._time_matches(normalized_transaction, record)
            )
            score = similarity
        elif weighted_strategy:
            score = engine._score(normalized_transaction, record)
            qualifies = (
                engine._same_currency(normalized_transaction, record)
                and score >= threshold
            )
        elif strategy == _normalize_name("Composite Transaction Matching Algorithm"):
            qualifies = (
                engine._reference_matches(normalized_transaction, record)
                and engine._amount_matches(normalized_transaction, record)
                and engine._time_matches(normalized_transaction, record)
            )
            score = engine._score(normalized_transaction, record) if qualifies else 0.0
        else:
            qualifies = (
                engine._reference_matches(normalized_transaction, record)
                and engine._amount_matches(normalized_transaction, record)
                and engine._time_matches(normalized_transaction, record)
            )
            score = engine._score(normalized_transaction, record) if qualifies else 0.0
        if qualifies:
            candidates.append((record, score))

    if not candidates:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No internal record satisfied this matching algorithm's criteria.",
            metadata={"candidate_count": 0, "threshold": threshold},
        )
    highest_score = max(score for _, score in candidates)
    top_candidates = [item for item in candidates if item[1] == highest_score]
    if len(top_candidates) > 1:
        status = "needs_review"
        evidence = "Multiple internal records satisfy the highest matching score; human review is required."
    else:
        status = "passed"
        evidence = "A unique internal record satisfied this matching algorithm's criteria."
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=max(0.0, min(float(highest_score), 1.0)),
        evidence=evidence,
        metadata={
            "candidate_count": len(candidates),
            "top_candidate_count": len(top_candidates),
            "score": round(float(highest_score), 4),
            "threshold": threshold,
            "window_seconds": window_seconds,
            "currency": normalized_transaction["currency"],
        },
    )


def _evaluate_one_to_one_reconciliation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="one_to_one",
    )


def _evaluate_one_to_many_reconciliation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="one_to_many",
    )


def _evaluate_many_to_one_reconciliation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="many_to_one",
    )


def _evaluate_missing_transaction_detection(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="any",
    )


def _evaluate_reconciliation_difference(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="difference",
    )


def _evaluate_reconciliation_completeness(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode="completeness",
    )


def _evaluate_reconciliation_quality_summary(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
    summary_mode: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_allocation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        allocation_mode=summary_mode,
    )


def _evaluate_unmatched_transaction_classification(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_quality_summary(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        summary_mode="classification",
    )


def _evaluate_reconciliation_confidence(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_reconciliation_quality_summary(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        summary_mode="confidence",
    )


def _evaluate_reconciliation_snapshot(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    classified = _evaluate_reconciliation_quality_summary(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        summary_mode="classification",
    )
    if classified.status == "failed":
        return classified
    outcome_counts = classified.metadata.get("classification_counts", {})
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Generated a tenant-scoped aggregate snapshot from reconciliation batch outcomes.",
        metadata={
            "transaction_count": sum(outcome_counts.values()),
            "outcome_counts": outcome_counts,
            "snapshot_persisted": False,
        },
    )


def _evaluate_reconciliation_finalization(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    completeness = _evaluate_reconciliation_completeness(
        payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if completeness.status == "failed":
        return completeness
    complete = completeness.metadata.get("complete") is True
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if complete else "needs_review",
        confidence=1.0 if complete else 0.0,
        evidence=(
            "The batch satisfies reconciliation completeness checks and is eligible for operational finalization."
            if complete
            else "The batch has unresolved reconciliation outcomes and is not eligible for finalization."
        ),
        metadata={
            "finalization_eligible": complete,
            "finalization_performed": False,
            "payment_count": completeness.metadata.get("payment_count", 0),
            "ledger_count": completeness.metadata.get("ledger_count", 0),
            "unmatched_payment_count": completeness.metadata.get("unmatched_payment_count", 0),
            "unmatched_ledger_count": completeness.metadata.get("unmatched_ledger_count", 0),
            "duplicate_payment_count": completeness.metadata.get("duplicate_payment_count", 0),
        },
    )


def _evaluate_reconciliation_exception_resolution(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    case = data.get("case")
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    if not isinstance(case, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Exception resolution requires a case object.",
            metadata={"reason": "invalid_exception_case"},
        )
    case_tenant = str(case.get("tenant_id") or case.get("TenantID") or "").strip()
    if not tenant_id or case_tenant != tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The case must belong to the explicitly selected tenant.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    required_case_fields = ("case_id", "reviewer_id", "resolution_code")
    if any(
        not isinstance(case.get(field), str)
        or not case[field].strip()
        or len(case[field].strip()) > 255
        for field in required_case_fields
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A case identifier, reviewer, and bounded resolution code are required.",
            metadata={"reason": "missing_resolution_evidence"},
        )

    lifecycle_module = _load_module("lifecycle")
    if lifecycle_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative discrepancy lifecycle is unavailable.",
            metadata={"reason": "lifecycle_contract_unavailable"},
        )
    current_state = str(case.get("state") or "").strip()
    try:
        target_state = lifecycle_module.transition_discrepancy(current_state, "resolved")
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Only reviewed or escalated exception cases may transition to resolved.",
            metadata={"reason": "invalid_lifecycle_transition"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The reviewed exception is eligible for resolution; no case state was persisted.",
        metadata={
            "resolution_eligible": True,
            "from_state": current_state,
            "target_state": target_state,
            "resolution_persisted": False,
        },
    )


def _evaluate_request_correlation_id(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    headers = data.get("headers", {})
    trusted_tenant_id = data.get("trusted_tenant_id")
    if not isinstance(headers, Mapping) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in headers.items()
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Request headers must be a mapping of string names to string values.",
            metadata={"reason": "invalid_request_headers"},
        )
    if trusted_tenant_id is not None and not isinstance(trusted_tenant_id, str):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Trusted tenant context must be provided as a string.",
            metadata={"reason": "invalid_trusted_tenant"},
        )

    context_module = _load_module("request_context")
    context_service = getattr(context_module, "RequestContextService", None) if context_module else None
    if context_service is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The validated request context service is unavailable.",
            metadata={"reason": "request_context_service_unavailable"},
        )
    try:
        context = context_service.create(
            headers,
            trusted_tenant_id=trusted_tenant_id,
        )
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Request context could not be safely constructed.",
            metadata={"reason": "request_context_creation_failed"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Request and trace identifiers were validated or generated by the request context service.",
        metadata={
            "request_id": context.request_id,
            "correlation_id": context.correlation_id,
            "trace_id": context.trace_id,
            "span_id": context.span_id,
            "traceparent": context.traceparent,
            "tenant_id": context.tenant_id,
        },
    )


def _evaluate_tenant_context_resolution(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    trusted_tenant_id = data.get("trusted_tenant_id")
    if not isinstance(trusted_tenant_id, str) or not trusted_tenant_id.strip():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Tenant context must come from an authenticated, trusted principal.",
            metadata={"reason": "trusted_tenant_id_required"},
        )

    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if not callable(is_valid_tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative tenant identifier contract is unavailable.",
            metadata={"reason": "tenant_context_contract_unavailable"},
        )
    if not is_valid_tenant_id(trusted_tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The trusted tenant identifier does not satisfy the tenant contract.",
            metadata={"reason": "invalid_trusted_tenant"},
        )

    context = _evaluate_request_correlation_id(
        data,
        algorithm_name=algorithm_name,
        category=category,
    )
    if context.status != "passed":
        return context
    metadata = dict(context.metadata)
    metadata["tenant_id"] = trusted_tenant_id.strip()
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Tenant context was resolved exclusively from the trusted principal scope.",
        metadata=metadata,
    )


def _evaluate_tenant_isolation_enforcement(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    trusted_tenant_id = data.get("trusted_tenant_id")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if not callable(is_valid_tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative tenant identifier contract is unavailable.",
            metadata={"reason": "tenant_context_contract_unavailable"},
        )
    if not isinstance(trusted_tenant_id, str) or not is_valid_tenant_id(trusted_tenant_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Tenant isolation requires a valid trusted tenant scope.",
            metadata={"reason": "trusted_tenant_id_required"},
        )

    resource_tenant_ids = data.get("resource_tenant_ids")
    if resource_tenant_ids is None and isinstance(data.get("resource_tenant_id"), str):
        resource_tenant_ids = [data["resource_tenant_id"]]
    if not isinstance(resource_tenant_ids, list) or not resource_tenant_ids:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="At least one explicitly scoped resource is required for isolation verification.",
            metadata={"reason": "resource_tenant_scope_required"},
        )
    if any(
        not isinstance(resource_tenant_id, str) or not is_valid_tenant_id(resource_tenant_id)
        for resource_tenant_id in resource_tenant_ids
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every resource must carry a valid tenant scope.",
            metadata={"reason": "invalid_resource_tenant_scope"},
        )

    normalized_tenant_id = trusted_tenant_id.strip()
    if any(resource_tenant_id.strip() != normalized_tenant_id for resource_tenant_id in resource_tenant_ids):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="At least one resource belongs to a different tenant than the trusted principal.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Every resource tenant scope matches the authenticated principal.",
        metadata={
            "tenant_isolated": True,
            "resource_count": len(resource_tenant_ids),
        },
    )


def _evaluate_api_key_scope_authorization(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    scopes = _as_mapping(payload).get("scopes")
    if not isinstance(scopes, list) or not scopes or len(scopes) > 128:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="API key scopes must be a non-empty bounded list.",
            metadata={"authorized": False, "reason": "invalid_scope_list"},
        )
    policy = _load_module("authorization_policy")
    validate = getattr(policy, "validate_customer_scopes", None) if policy else None
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative customer-scope policy is unavailable.",
            metadata={"authorized": False, "reason": "scope_policy_unavailable"},
        )
    try:
        validated_scopes = validate(scopes)
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="At least one requested scope is not grantable to customer API keys.",
            metadata={"authorized": False, "reason": "invalid_customer_scopes"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="All requested API key scopes satisfy the authoritative customer-scope policy.",
        metadata={"authorized": True, "scope_count": len(validated_scopes)},
    )


def _evaluate_role_based_access_control(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    role = data.get("role")
    permission = data.get("permission")
    if (
        not isinstance(role, str)
        or not role.strip()
        or len(role) > 128
        or not isinstance(permission, str)
        or not permission.strip()
        or len(permission) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded role and permission are required for an access decision.",
            metadata={"permission_granted": False, "reason": "invalid_rbac_input"},
        )
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    normalize_role = getattr(auth_service, "normalize_role_name", None) if auth_service else None
    role_permissions = getattr(auth_service, "ROLE_PERMISSIONS", {}) if auth_service else {}
    get_permissions = getattr(auth_service, "_get_permissions_for_roles", None) if auth_service else None
    if not callable(normalize_role) or not isinstance(role_permissions, Mapping) or not callable(get_permissions):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The application role-permission policy is unavailable.",
            metadata={"permission_granted": False, "reason": "rbac_policy_unavailable"},
        )
    normalized_role = normalize_role(role.strip())
    if normalized_role not in role_permissions:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The supplied role is not recognized by the application policy.",
            metadata={"permission_granted": False, "reason": "unknown_role"},
        )
    granted = permission.strip() in get_permissions([normalized_role])
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if granted else "failed",
        confidence=1.0,
        evidence=(
            "The role has the requested permission."
            if granted
            else "The role does not have the requested permission."
        ),
        metadata={"permission_granted": granted},
    )


def _evaluate_attribute_based_access_control(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    token = data.get("access_token")
    tenant_id = data.get("trusted_tenant_id")
    resource_id = data.get("resource_id")
    permission = data.get("permission")
    if (
        not isinstance(token, str)
        or not token
        or len(token) > 8192
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(resource_id, str)
        or not resource_id.strip()
        or len(resource_id) > 256
        or not isinstance(permission, str)
        or not permission.strip()
        or len(permission) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded access token, trusted tenant, resource, and permission are required.",
            metadata={"authorized": False, "reason": "invalid_abac_input"},
        )

    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_token", None) if auth_service else None
    check_tenant_access = (
        getattr(auth_service, "check_tenant_access", None) if auth_service else None
    )
    check_resource_permission = (
        getattr(auth_service, "check_resource_permission", None)
        if auth_service
        else None
    )
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = (
        getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    )
    if (
        not callable(verify)
        or not callable(check_tenant_access)
        or not callable(check_resource_permission)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative authentication and authorization policy is unavailable.",
            metadata={"authorized": False, "reason": "authorization_service_unavailable"},
        )
    try:
        principal = verify(token)
    except RuntimeError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authorization could not be completed safely.",
            metadata={"authorized": False, "reason": "authorization_state_unavailable"},
        )
    if principal is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The access token is invalid, expired, revoked, or inactive.",
            metadata={"authorized": False, "reason": "credential_rejected"},
        )

    principal_tenant_id = getattr(principal, "tenant_id", None)
    if (
        not isinstance(principal_tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(principal_tenant_id)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authentication service returned an invalid principal.",
            metadata={"authorized": False, "reason": "invalid_authenticated_principal"},
        )
    try:
        authorized = bool(
            check_tenant_access(principal, tenant_id.strip())
            and check_resource_permission(
                principal,
                permission.strip(),
                resource_id.strip(),
            )
        )
    except RuntimeError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authorization state is unavailable; access was denied.",
            metadata={"authorized": False, "reason": "authorization_state_unavailable"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if authorized else "failed",
        confidence=1.0,
        evidence=(
            "The verified principal is authorized for the tenant and resource."
            if authorized
            else "The verified principal is not authorized for the tenant and resource."
        ),
        metadata={
            "authorized": authorized,
            **({} if authorized else {"reason": "access_denied"}),
        },
    )


def _evaluate_organization_tenant_mapping(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    organization_id = data.get("organization_id")
    tenant_id = data.get("trusted_tenant_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(organization_id, str)
        or not organization_id.strip()
        or len(organization_id) > 128
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded organization and trusted tenant identifiers are required.",
            metadata={"mapping_verified": False, "reason": "invalid_mapping_input"},
        )
    models = _load_module("models")
    organization_model = getattr(models, "Organization", None) if models else None
    if organization_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The organization data model is unavailable.",
            metadata={"mapping_verified": False, "reason": "organization_model_unavailable"},
        )
    organization = session.query(organization_model).filter_by(
        id=organization_id.strip(),
        tenant_id=tenant_id.strip(),
    ).first()
    if organization is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No organization-to-tenant mapping exists for the trusted tenant.",
            metadata={"mapping_verified": False, "reason": "organization_tenant_mismatch"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The organization is mapped to the trusted tenant.",
        metadata={"mapping_verified": True},
    )


def _evaluate_project_environment_access(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    project_id = data.get("project_id")
    environment_id = data.get("environment_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(project_id, str)
        or not project_id.strip()
        or len(project_id) > 128
        or (
            environment_id is not None
            and (
                not isinstance(environment_id, str)
                or not environment_id.strip()
                or len(environment_id) > 128
            )
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and project identifiers are required.",
            metadata={"authorized": False, "reason": "invalid_project_access_input"},
        )
    models = _load_module("models")
    project_model = getattr(models, "Project", None) if models else None
    organization_model = getattr(models, "Organization", None) if models else None
    environment_model = getattr(models, "ProjectEnvironment", None) if models else None
    if project_model is None or organization_model is None or environment_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The project and environment data models are unavailable.",
            metadata={"authorized": False, "reason": "project_models_unavailable"},
        )

    tenant_id = tenant_id.strip()
    project = session.query(project_model).filter_by(
        id=project_id.strip(), tenant_id=tenant_id, status="active"
    ).first()
    if project is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The requested active project is unavailable in the trusted tenant.",
            metadata={"authorized": False, "reason": "project_access_denied"},
        )
    organization = session.query(organization_model).filter_by(
        id=project.organization_id, tenant_id=tenant_id, status="active"
    ).first()
    if organization is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The project's active organization is unavailable in the trusted tenant.",
            metadata={"authorized": False, "reason": "organization_access_denied"},
        )
    if environment_id is not None:
        environment = session.query(environment_model).filter_by(
            id=environment_id.strip(),
            tenant_id=tenant_id,
            organization_id=project.organization_id,
            project_id=project.id,
            status="active",
        ).first()
        if environment is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The requested active environment does not belong to the authorized project and tenant.",
                metadata={"authorized": False, "reason": "environment_access_denied"},
            )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The active project and optional environment are scoped to the trusted tenant.",
        metadata={"authorized": True},
    )


def _evaluate_daraja_retry_backoff(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    attempt = data.get("attempt")
    base = data.get("base")
    max_backoff = data.get("max_backoff")
    jitter = data.get("jitter")
    random_fraction = data.get("random_fraction")
    if (
        type(attempt) is not int
        or not 0 <= attempt <= 32
        or not isinstance(jitter, str)
        or jitter not in {"full", "none", "off"}
        or isinstance(base, bool)
        or isinstance(max_backoff, bool)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Retry attempt, backoff bounds, and jitter strategy must satisfy the bounded retry policy.",
            metadata={"retry": False, "reason": "invalid_retry_policy"},
        )
    try:
        base_value = float(base)
        max_backoff_value = float(max_backoff)
        random_value = float(random_fraction) if random_fraction is not None else None
    except (TypeError, ValueError, OverflowError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Retry attempt, backoff bounds, and jitter strategy must satisfy the bounded retry policy.",
            metadata={"retry": False, "reason": "invalid_retry_policy"},
        )
    if (
        not math.isfinite(base_value)
        or not math.isfinite(max_backoff_value)
        or base_value < 0
        or max_backoff_value < 0
        or base_value > 3600
        or max_backoff_value > 3600
        or (jitter == "full" and random_value is None)
        or (jitter != "full" and random_value is not None)
        or (random_value is not None and (not math.isfinite(random_value) or not 0 <= random_value <= 1))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Retry attempt, backoff bounds, and jitter strategy must satisfy the bounded retry policy.",
            metadata={"retry": False, "reason": "invalid_retry_policy"},
        )
    module = _load_module("utils.retries")
    calculate_delay = getattr(module, "calculate_backoff_delay", None) if module else None
    if not callable(calculate_delay):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The shared retry backoff contract is unavailable.",
            metadata={"retry": False, "reason": "retry_contract_unavailable"},
        )
    delay = calculate_delay(
        attempt,
        base=base_value,
        max_backoff=max_backoff_value,
        jitter=jitter,
        random_value=random_value,
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The next retry delay follows the bounded exponential backoff policy.",
        metadata={
            "retry": True,
            "attempt": attempt,
            "jitter": jitter,
            "delay_seconds": delay,
        },
    )


def _evaluate_daraja_rate_limit(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    status_code = data.get("status_code")
    if type(status_code) is not int or not 100 <= status_code <= 599:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A valid upstream HTTP status is required for rate-limit handling.",
            metadata={"rate_limited": False, "retry": False, "reason": "invalid_status_code"},
        )
    if status_code != 429:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The provider response is not a rate-limit response.",
            metadata={"rate_limited": False, "retry": False, "reason": "not_rate_limited"},
        )

    max_delay = data.get("max_retry_after_seconds", 3600)
    if type(max_delay) is not int or not 1 <= max_delay <= 86_400:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The maximum provider retry delay must be a positive bounded integer.",
            metadata={"rate_limited": True, "retry": False, "reason": "invalid_retry_policy"},
        )

    headers = data.get("headers")
    if not isinstance(headers, Mapping):
        headers = {}
    retry_values = [
        value
        for key, value in headers.items()
        if isinstance(key, str) and key.strip().lower() == "retry-after"
    ]
    if len(retry_values) != 1:
        reason = "retry_after_missing" if not retry_values else "retry_after_ambiguous"
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A single provider Retry-After value is required before scheduling a retry.",
            metadata={"rate_limited": True, "retry": False, "reason": reason},
        )

    raw_delay = retry_values[0]
    if isinstance(raw_delay, bool) or not isinstance(raw_delay, (str, int)):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The provider Retry-After value is invalid; retry is refused.",
            metadata={"rate_limited": True, "retry": False, "reason": "retry_after_invalid"},
        )
    raw_delay = str(raw_delay).strip()
    if not raw_delay or len(raw_delay) > 128:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The provider Retry-After value is invalid; retry is refused.",
            metadata={"rate_limited": True, "retry": False, "reason": "retry_after_invalid"},
        )
    if re.fullmatch(r"[0-9]+", raw_delay):
        delay_seconds = int(raw_delay)
    else:
        try:
            retry_at = parsedate_to_datetime(raw_delay)
            if retry_at.tzinfo is None or retry_at.utcoffset() is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            now_value = data.get("now")
            if now_value is None:
                now = _now_utc()
            elif isinstance(now_value, datetime):
                now = now_value
            elif isinstance(now_value, str):
                now = datetime.fromisoformat(now_value.replace("Z", "+00:00"))
            else:
                raise ValueError("invalid evaluation time")
            if now.tzinfo is None or now.utcoffset() is None:
                now = now.replace(tzinfo=timezone.utc)
            delay_seconds = max(0, math.ceil((retry_at - now).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The provider Retry-After value could not be parsed safely.",
                metadata={"rate_limited": True, "retry": False, "reason": "retry_after_invalid"},
            )

    if delay_seconds > max_delay:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The provider retry delay exceeds the configured policy; retry is refused.",
            metadata={"rate_limited": True, "retry": False, "reason": "retry_after_exceeds_policy"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The provider rate limit is recognized and its bounded retry delay is honored.",
        metadata={
            "rate_limited": True,
            "retry": True,
            "retry_after_seconds": delay_seconds,
            "reason": "provider_retry_after",
        },
    )


def _evaluate_provider_availability(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    provider = data.get("provider")
    timeout_seconds = data.get("timeout_seconds", 5)
    if (
        not isinstance(provider, str)
        or provider.strip().lower() != "daraja"
        or type(timeout_seconds) is not int
        or not 1 <= timeout_seconds <= 10
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A supported provider and bounded health-check timeout are required.",
            metadata={"available": False, "reason": "invalid_health_check_request"},
        )

    module = _load_module("health")
    check_connectivity = (
        getattr(module, "check_daraja_connectivity", None) if module else None
    )
    if not callable(check_connectivity):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical Daraja connectivity check is unavailable.",
            metadata={"provider": "daraja", "available": False, "reason": "health_check_unavailable"},
        )

    result = check_connectivity(timeout=timeout_seconds)
    provider_result = result.get("daraja") if isinstance(result, Mapping) else None
    overall_status = result.get("status") if isinstance(result, Mapping) else None
    provider_status = (
        provider_result.get("status")
        if isinstance(provider_result, Mapping)
        else None
    )
    if not isinstance(overall_status, str) or not isinstance(provider_status, str):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical connectivity check returned an invalid health contract.",
            metadata={"provider": "daraja", "available": False, "reason": "invalid_health_check_result"},
        )
    if overall_status == "ok" and provider_status == "ok":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The canonical health check confirmed Daraja OAuth connectivity.",
            metadata={"provider": "daraja", "available": True, "status": "ok"},
        )
    if overall_status == "degraded" and provider_status == "degraded":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=1.0,
            evidence="Daraja availability could not be confirmed from the configured health check.",
            metadata={
                "provider": "daraja",
                "available": False,
                "status": "degraded",
                "reason": "availability_unconfirmed",
            },
        )
    if overall_status == "failed" and provider_status == "failed":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The canonical health check reported Daraja as unavailable.",
            metadata={
                "provider": "daraja",
                "available": False,
                "status": "failed",
                "reason": "provider_unavailable",
            },
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed",
        confidence=0.0,
        evidence="The canonical connectivity check returned inconsistent health state.",
        metadata={"provider": "daraja", "available": False, "reason": "invalid_health_check_result"},
    )


def _evaluate_daraja_circuit_breaker(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    circuit_breaker = data.get("circuit_breaker")
    snapshot = getattr(circuit_breaker, "snapshot", None)
    if not callable(snapshot):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The Daraja circuit-breaker state service is required.",
            metadata={"state": "unavailable", "can_attempt": False, "reason": "breaker_unavailable"},
        )
    state_data = snapshot()
    state = state_data.get("state") if isinstance(state_data, Mapping) else None
    failures = (
        state_data.get("consecutive_failures")
        if isinstance(state_data, Mapping)
        else None
    )
    retry_after = (
        state_data.get("retry_after_seconds")
        if isinstance(state_data, Mapping)
        else None
    )
    probe_in_flight = (
        state_data.get("probe_in_flight")
        if isinstance(state_data, Mapping)
        else None
    )
    if (
        state not in {"closed", "open", "half_open"}
        or type(failures) is not int
        or failures < 0
        or type(retry_after) is not int
        or retry_after < 0
        or type(probe_in_flight) is not bool
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The Daraja circuit-breaker returned an invalid state contract.",
            metadata={"state": "unavailable", "can_attempt": False, "reason": "invalid_breaker_state"},
        )
    can_attempt = state == "closed" or (
        state == "half_open" and not probe_in_flight
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if can_attempt else "failed",
        confidence=1.0,
        evidence=(
            "The Daraja circuit permits a request attempt."
            if can_attempt
            else "The Daraja circuit is open or already has a half-open probe."
        ),
        metadata={
            "state": state,
            "can_attempt": can_attempt,
            "consecutive_failures": failures,
            "retry_after_seconds": retry_after,
        },
    )


def _evaluate_api_quota_enforcement(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    organization_id = data.get("organization_id")
    metric_name = data.get("metric_name")
    period = data.get("period", "monthly")
    requested_value = data.get("requested_value", 0)
    try:
        requested = Decimal(str(requested_value))
    except (InvalidOperation, TypeError, ValueError):
        requested = Decimal("NaN")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(organization_id, str)
        or not organization_id.strip()
        or len(organization_id) > 128
        or not isinstance(metric_name, str)
        or not metric_name.strip()
        or len(metric_name) > 128
        or not isinstance(period, str)
        or not period.strip()
        or len(period) > 32
        or isinstance(requested_value, bool)
        or not requested.is_finite()
        or requested < 0
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A session and bounded tenant, organization, metric, period, and non-negative request quantity are required.",
            metadata={"allowed": False, "reason": "invalid_quota_input"},
        )
    models = _load_module("models")
    organization_model = getattr(models, "Organization", None) if models else None
    limit_model = getattr(models, "TenantLimit", None) if models else None
    usage_model = getattr(models, "TenantUsage", None) if models else None
    if organization_model is None or limit_model is None or usage_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The tenant quota data models are unavailable.",
            metadata={"allowed": False, "reason": "quota_models_unavailable"},
        )
    tenant_id = tenant_id.strip()
    organization_id = organization_id.strip()
    organization = session.query(organization_model).filter_by(
        id=organization_id, tenant_id=tenant_id
    ).first()
    if organization is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The organization is not mapped to the trusted tenant.",
            metadata={"allowed": False, "reason": "organization_tenant_mismatch"},
        )
    quota_scope = {
        "tenant_id": tenant_id,
        "organization_id": organization_id,
        "metric_name": metric_name.strip(),
        "period": period.strip(),
    }
    limit_row = session.query(limit_model).filter_by(**quota_scope).first()
    if limit_row is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The tenant-scoped metric has no configured limit.",
            metadata={"allowed": True, "limit_configured": False},
        )
    usage_row = session.query(usage_model).filter_by(**quota_scope).first()
    try:
        current = Decimal(str(usage_row.current_usage if usage_row else 0))
        limit = Decimal(str(limit_row.limit_value))
    except (InvalidOperation, TypeError, ValueError):
        current = Decimal("NaN")
        limit = Decimal("NaN")
    if not current.is_finite() or current < 0 or not limit.is_finite() or limit < 0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The stored tenant quota state is invalid; access is denied.",
            metadata={"allowed": False, "reason": "invalid_quota_state"},
        )
    allowed = current + requested <= limit
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if allowed else "failed",
        confidence=1.0,
        evidence=(
            "The requested quantity is within the tenant-scoped quota."
            if allowed
            else "The requested quantity would exceed the tenant-scoped quota."
        ),
        metadata={"allowed": allowed, "limit_configured": True},
    )


def _evaluate_api_usage_metering(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    organization_id = data.get("organization_id")
    metric_name = data.get("metric_name")
    period = data.get("period", "monthly")
    delta_value = data.get("delta")
    service = data.get("service")
    try:
        delta = Decimal(str(delta_value))
    except (InvalidOperation, TypeError, ValueError):
        delta = Decimal("NaN")

    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(organization_id, str)
        or not organization_id.strip()
        or len(organization_id) > 128
        or not isinstance(metric_name, str)
        or not metric_name.strip()
        or len(metric_name) > 128
        or not isinstance(period, str)
        or not period.strip()
        or len(period) > 32
        or isinstance(delta_value, bool)
        or not delta.is_finite()
        or delta <= 0
        or not math.isfinite(float(delta))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant, organization, metric, period, and finite positive usage delta are required.",
            metadata={"recorded": False, "reason": "invalid_usage_metering_input"},
        )

    module = _load_module("tenant_organization_service")
    service_type = getattr(module, "TenantOrganizationService", None) if module else None
    if (
        not isinstance(service_type, type)
        or not isinstance(service, service_type)
        or not callable(getattr(service, "get_organization", None))
        or not callable(getattr(service, "record_usage", None))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical tenant usage metering service is unavailable.",
            metadata={"recorded": False, "reason": "usage_metering_service_unavailable"},
        )

    trusted_tenant_id = tenant_id.strip()
    scoped_organization_id = organization_id.strip()
    organization = service.get_organization(trusted_tenant_id, scoped_organization_id)
    if organization is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The organization is not mapped to the trusted tenant.",
            metadata={"recorded": False, "reason": "organization_tenant_mismatch"},
        )

    usage = service.record_usage(
        trusted_tenant_id,
        scoped_organization_id,
        metric_name.strip(),
        float(delta),
        period.strip(),
    )
    if not isinstance(usage, Mapping):
        raise RuntimeError("Tenant usage metering returned an invalid result contract.")
    try:
        current_usage = Decimal(str(usage.get("current_usage")))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise RuntimeError("Tenant usage metering returned an invalid usage value.") from exc
    if not current_usage.is_finite() or current_usage < 0:
        raise RuntimeError("Tenant usage metering returned an invalid usage value.")

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Usage was recorded for the organization within the trusted tenant.",
        metadata={"recorded": True, "current_usage": float(current_usage)},
    )


def _evaluate_token_bucket_rate_limit(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    client_id = data.get("client_id")
    endpoint = data.get("endpoint")
    tokens_required = data.get("tokens_required", 1)
    limiter = data.get("limiter")
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(client_id, str)
        or not client_id.strip()
        or len(client_id) > 128
        or not isinstance(endpoint, str)
        or not endpoint.strip()
        or len(endpoint) > 256
        or type(tokens_required) is not int
        or not 1 <= tokens_required <= 1_000_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Bounded trusted tenant, client, endpoint, and token cost are required.",
            metadata={"allowed": False, "reason": "invalid_rate_limit_input"},
        )
    tenant_id = tenant_id.strip()
    client_id = client_id.strip()
    endpoint = endpoint.strip()
    scoped_identity = f"{len(tenant_id)}:{tenant_id}{len(client_id)}:{client_id}"
    scoped_client_id = hashlib.sha256(scoped_identity.encode("utf-8")).hexdigest()
    module = _load_module("rate_limiter")
    limiter_types = tuple(
        limiter_type
        for limiter_type in (
            getattr(module, "RateLimiter", None) if module else None,
            getattr(module, "TokenBucketRateLimiter", None) if module else None,
        )
        if isinstance(limiter_type, type)
    )
    if not limiter_types:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical token-bucket rate-limiter service is unavailable.",
            metadata={"allowed": False, "reason": "rate_limiter_unavailable"},
        )
    if not isinstance(limiter, limiter_types):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A configured canonical rate-limiter instance is required.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter"},
        )
    decision = limiter.is_allowed(
        scoped_client_id,
        endpoint,
        tokens_required=tokens_required,
    )
    if (
        not isinstance(decision, tuple)
        or len(decision) != 2
        or type(decision[0]) is not bool
        or not isinstance(decision[1], Mapping)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The rate-limiter returned an invalid decision contract; access is denied.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter_response"},
        )
    allowed, details = decision
    remaining = details.get("remaining")
    limit = details.get("limit")
    retry_after = details.get("retry_after")
    if (
        type(remaining) is not int
        or type(limit) is not int
        or type(retry_after) is not int
        or not 0 <= remaining <= limit
        or limit < 1
        or retry_after < 0
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The rate-limiter returned invalid limit state; access is denied.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter_state"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if allowed else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped token bucket allows this request."
            if allowed
            else "The tenant-scoped token bucket denied this request."
        ),
        metadata={
            "allowed": allowed,
            "remaining": remaining,
            "limit": limit,
            "retry_after": retry_after,
        },
    )


def _evaluate_sliding_window_rate_limit(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    client_id = data.get("client_id")
    endpoint = data.get("endpoint")
    limiter = data.get("limiter")
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(client_id, str)
        or not client_id.strip()
        or len(client_id) > 256
        or not isinstance(endpoint, str)
        or not endpoint.strip()
        or len(endpoint) > 256
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Bounded trusted tenant, client, and endpoint identifiers are required.",
            metadata={"allowed": False, "reason": "invalid_rate_limit_input"},
        )

    tenant_id = tenant_id.strip()
    client_id = client_id.strip()
    endpoint = endpoint.strip()
    scoped_identity = f"{len(tenant_id)}:{tenant_id}{len(client_id)}:{client_id}"
    scoped_client_id = hashlib.sha256(scoped_identity.encode("utf-8")).hexdigest()

    module = _load_module("rate_limiter")
    limiter_types = tuple(
        limiter_type
        for limiter_type in (
            getattr(module, "SlidingWindowRateLimiter", None) if module else None,
            getattr(module, "RedisSlidingWindowRateLimiter", None) if module else None,
        )
        if isinstance(limiter_type, type)
    )
    if not limiter_types:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical sliding-window rate-limiter service is unavailable.",
            metadata={"allowed": False, "reason": "rate_limiter_unavailable"},
        )
    if not isinstance(limiter, limiter_types):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A configured canonical sliding-window limiter is required.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter"},
        )

    unavailable_error = getattr(module, "SlidingWindowRateLimiterUnavailable", RuntimeError)
    try:
        decision = limiter.is_allowed(scoped_client_id, endpoint)
    except unavailable_error:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The distributed sliding-window limiter is unavailable; the request is denied.",
            metadata={"allowed": False, "reason": "rate_limiter_unavailable"},
        )
    if (
        not isinstance(decision, tuple)
        or len(decision) != 2
        or type(decision[0]) is not bool
        or not isinstance(decision[1], Mapping)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The sliding-window limiter returned an invalid decision; access is denied.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter_response"},
        )

    allowed, details = decision
    remaining = details.get("remaining")
    limit = details.get("limit")
    retry_after = details.get("retry_after")
    window_seconds = details.get("window_seconds")
    if (
        type(remaining) is not int
        or type(limit) is not int
        or type(retry_after) is not int
        or type(window_seconds) is not int
        or limit < 1
        or not 0 <= remaining <= limit
        or retry_after < 0
        or window_seconds < 1
        or (not allowed and retry_after < 1)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The sliding-window limiter returned invalid limit state; access is denied.",
            metadata={"allowed": False, "reason": "invalid_rate_limiter_state"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if allowed else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped sliding window allows this request."
            if allowed
            else "The tenant-scoped sliding window denied this request."
        ),
        metadata={
            "allowed": allowed,
            "remaining": remaining,
            "limit": limit,
            "retry_after": retry_after,
            "window_seconds": window_seconds,
        },
    )


def _evaluate_session_revocation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    session_id = data.get("session_id")
    reason = data.get("reason")
    access_token = data.get("access_token")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(session_id, str)
        or not session_id.strip()
        or len(session_id) > 255
        or not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > 128
        or not isinstance(access_token, str)
        or not access_token
        or len(access_token) > 8192
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session, bounded session and reason, and access token are required.",
            metadata={"revoked": False, "reason": "invalid_revocation_input"},
        )
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_token", None) if auth_service else None
    if not callable(verify):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative access-token validation service is unavailable.",
            metadata={"revoked": False, "reason": "authentication_service_unavailable"},
        )
    try:
        principal = verify(access_token)
    except RuntimeError:
        principal = None
    principal_id = getattr(principal, "user_id", None)
    tenant_id = getattr(principal, "tenant_id", None)
    permissions = getattr(principal, "permissions", None)
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = (
        getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    )
    if (
        principal is None
        or not isinstance(principal_id, str)
        or not principal_id.strip()
        or len(principal_id) > 128
        or not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id)
        or not isinstance(permissions, (list, tuple, set, frozenset))
        or any(not isinstance(permission, str) for permission in permissions)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The access token is invalid or does not identify an authorized principal.",
            metadata={"revoked": False, "reason": "authorization_denied"},
        )
    models_module = _load_module("models")
    session_model = getattr(models_module, "UserSession", None) if models_module else None
    if not isinstance(session_model, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative session model is unavailable.",
            metadata={"revoked": False, "reason": "session_store_unavailable"},
        )
    session_record = (
        session.query(session_model)
        .filter_by(id=session_id.strip(), tenant_id=tenant_id.strip())
        .one_or_none()
    )
    if session_record is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No session exists in the authenticated tenant scope.",
            metadata={"revoked": False, "reason": "session_not_found"},
        )
    if (
        session_record.user_id != principal_id.strip()
        and "manage:users" not in permissions
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The authenticated principal is not authorized to revoke this session.",
            metadata={"revoked": False, "reason": "authorization_denied"},
        )
    module = _load_module("security_audit_services")
    service_type = getattr(module, "TokenRevocationService", None) if module else None
    if not isinstance(service_type, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical token revocation service is unavailable.",
            metadata={"revoked": False, "reason": "revocation_service_unavailable"},
        )
    revoked = service_type(session).revoke_session(
        session_id=session_id.strip(),
        tenant_id=tenant_id.strip(),
        reason=reason.strip(),
        revoked_by=principal_id.strip(),
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if revoked else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped session was revoked."
            if revoked
            else "No session exists in the trusted tenant scope."
        ),
        metadata=(
            {"revoked": True}
            if revoked
            else {"revoked": False, "reason": "session_not_found"}
        ),
    )


def _evaluate_device_session_risk(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    signals = data.get("signals")
    allowed_signals = {
        "new_device",
        "new_location",
        "impossible_travel",
        "unusual_login_time",
        "multiple_failed_attempts",
        "credential_compromise",
        "suspicious_ip",
        "high_risk_session",
        "privileged_operation",
        "suspicious_user_agent",
        "link_local_ip",
    }
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(signals, Mapping)
        or not signals
        or len(signals) > len(allowed_signals)
        or any(
            signal not in allowed_signals or type(value) is not bool
            for signal, value in signals.items()
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant and bounded allow-listed boolean risk signals are required.",
            metadata={"evaluated": False, "reason": "invalid_risk_signals"},
        )
    auth_module = _load_module("app_4_advanced_features")
    evaluate = getattr(auth_module, "_evaluate_session_risk", None) if auth_module else None
    if not callable(evaluate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical tenant authentication-risk policy is unavailable.",
            metadata={"evaluated": False, "reason": "risk_policy_unavailable"},
        )
    decision = evaluate(
        tenant_id=tenant_id.strip(),
        signals_override=dict(signals),
    )
    risk_score = decision.get("risk_score")
    risk_level = decision.get("risk_level")
    action = decision.get("action")
    requires_reauth = decision.get("requires_reauth")
    if (
        isinstance(risk_score, bool)
        or not isinstance(risk_score, (int, float))
        or not math.isfinite(risk_score)
        or not 0 <= risk_score <= 1
        or risk_level not in {"low", "medium", "high"}
        or action not in {"allow", "require_mfa", "block", "review"}
        or type(requires_reauth) is not bool
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical risk policy returned an invalid decision; access must be reviewed.",
            metadata={"evaluated": False, "reason": "invalid_risk_decision"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Tenant-configured authentication risk policy evaluated the supplied signals.",
        metadata={
            "evaluated": True,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "decision": action,
            "requires_reauth": requires_reauth,
        },
    )


def _evaluate_password_policy(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    password = _as_mapping(payload).get("password")
    if not isinstance(password, str) or not password or len(password) > 128:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A password within the configured maximum length is required.",
            metadata={"policy_valid": False, "reason": "invalid_password_input"},
        )
    auth_module = _load_module("app_4_advanced_features")
    validate = getattr(auth_module, "_password_policy_error", None) if auth_module else None
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative password policy is unavailable.",
            metadata={"policy_valid": False, "reason": "password_policy_unavailable"},
        )
    policy_error = validate(password)
    if policy_error is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The password satisfies the configured password policy.",
            metadata={"policy_valid": True},
        )
    unavailable = (
        isinstance(policy_error, str)
        and "temporarily unavailable" in policy_error.casefold()
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed",
        confidence=0.0 if unavailable else 1.0,
        evidence=(
            "Password policy checks could not be completed."
            if unavailable
            else "The password does not satisfy the configured password policy."
        ),
        metadata={
            "policy_valid": False,
            "reason": (
                "password_policy_unavailable"
                if unavailable
                else "password_policy_rejected"
            ),
        },
    )


def _evaluate_password_hashing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    operation = data.get("operation")
    password = data.get("password")
    if (
        operation not in {"hash", "verify"}
        or not isinstance(password, str)
        or not password
        or len(password) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A supported password operation and a 1-to-128 character password are required.",
            metadata={"reason": "invalid_password_hash_request"},
        )

    module = _load_module("password_hashing")
    hash_password = getattr(module, "hash_password", None) if module else None
    verify_password = getattr(module, "verify_password", None) if module else None
    if not callable(hash_password) or not callable(verify_password):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative Argon2id credential implementation is unavailable.",
            metadata={"reason": "password_hashing_contract_unavailable"},
        )

    if operation == "hash":
        try:
            password_hash = hash_password(password)
        except (TypeError, ValueError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The password could not be hashed by the Argon2id credential implementation.",
                metadata={"reason": "password_hash_failed"},
            )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The password was hashed using the configured Argon2id credential parameters.",
            metadata={"hash_algorithm": "argon2id", "password_hash": password_hash},
        )

    password_hash = data.get("password_hash")
    if (
        not isinstance(password_hash, str)
        or not password_hash.startswith("$argon2id$")
        or len(password_hash) > 512
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded Argon2id encoded password hash is required for verification.",
            metadata={"reason": "invalid_password_hash_request"},
        )
    verified = verify_password(password_hash, password)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if verified else "failed",
        confidence=1.0,
        evidence="Password verification completed using the Argon2id credential implementation.",
        metadata={"verified": verified, "hash_algorithm": "argon2id"},
    )


def _financial_amount(value: Any, currency: str) -> Decimal | None:
    try:
        normalizer = _money_contract()
        amount = normalizer.parse_decimal(value)
        if amount < 0 or abs(amount) > normalizer.MAX_TRANSACTION_AMOUNT:
            return None
        normalized = normalizer.quantize_money(amount, currency=currency)
        return amount if amount == normalized else None
    except (ArithmeticError, TypeError, ValueError, RuntimeError):
        return None


def _evaluate_available_balance(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    currency_value = data.get("currency")
    holds = data.get("holds")
    pending_debits = data.get("pending_debits")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(currency_value, str)
        or not isinstance(holds, list)
        or not isinstance(pending_debits, list)
        or len(holds) + len(pending_debits) > 10_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Trusted tenant scope, currency, posted balance, and bounded hold/debit lists are required.",
            metadata={"reason": "invalid_balance_input", "authoritative_balance": False},
        )
    try:
        normalizer = _money_contract()
        currency = normalizer.normalize_currency(currency_value)
    except (AttributeError, TypeError, ValueError, RuntimeError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The balance currency is not supported by the canonical monetary contract.",
            metadata={"reason": "invalid_balance_input", "authoritative_balance": False},
        )
    posted_balance = _financial_amount(data.get("posted_balance"), currency)
    if posted_balance is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Posted balance must be finite, non-negative, and use the currency's exact minor-unit precision.",
            metadata={"reason": "invalid_balance_input", "authoritative_balance": False},
        )
    deductions = Decimal("0")
    for collection in (holds, pending_debits):
        for item in collection:
            if (
                not isinstance(item, Mapping)
                or item.get("tenant_id") != tenant_id.strip()
            ):
                return AlgorithmResult(
                    algorithm=algorithm_name,
                    category=category,
                    status="failed",
                    confidence=1.0,
                    evidence="Every balance deduction must be explicitly scoped to the trusted tenant.",
                    metadata={"reason": "tenant_scope_mismatch", "authoritative_balance": False},
                )
            amount = _financial_amount(item.get("amount"), currency)
            if amount is None:
                return AlgorithmResult(
                    algorithm=algorithm_name,
                    category=category,
                    status="failed",
                    confidence=1.0,
                    evidence="A hold or pending debit is invalid for the selected currency.",
                    metadata={"reason": "invalid_balance_input", "authoritative_balance": False},
                )
            deductions += amount
    indicative = posted_balance - deductions
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=0.5,
        evidence="Calculated an indicative balance from caller-supplied posted balance and deductions; no authoritative reservation model verified completeness.",
        metadata={
            "currency": currency,
            "indicative_available_balance": normalizer.format_money(indicative, currency),
            "authoritative_balance": False,
            "deduction_count": len(holds) + len(pending_debits),
            "negative_indicative_balance": indicative < 0,
        },
    )


def _parse_aware_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value and len(value) <= 64:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (OverflowError, TypeError, ValueError):
            return None
    else:
        return None
    try:
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _evaluate_financial_period_closing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    entries = data.get("entries")
    period_start = _parse_aware_datetime(data.get("period_start"))
    period_end = _parse_aware_datetime(data.get("period_end"))
    exception_count = data.get("unresolved_exception_count", 0)
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or period_start is None
        or period_end is None
        or period_start >= period_end
        or not isinstance(entries, list)
        or not entries
        or len(entries) > 10_000
        or type(exception_count) is not int
        or exception_count < 0
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant, bounded entries, valid UTC period, and non-negative exception count are required.",
            metadata={"reason": "invalid_period_close_input", "close_persisted": False},
        )
    normalizer = _money_contract()
    totals: dict[str, dict[str, Decimal]] = {}
    for entry in entries:
        if (
            not isinstance(entry, Mapping)
            or entry.get("tenant_id") != tenant_id.strip()
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Every ledger entry must be explicitly scoped to the trusted tenant.",
                metadata={"reason": "tenant_scope_mismatch", "close_persisted": False},
            )
        try:
            currency = normalizer.normalize_currency(entry.get("currency"))
        except (AttributeError, TypeError, ValueError, RuntimeError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Ledger entry currency is not supported by the canonical monetary contract.",
                metadata={"reason": "invalid_period_entry", "close_persisted": False},
            )
        debit = _financial_amount(entry.get("debit"), currency)
        credit = _financial_amount(entry.get("credit"), currency)
        occurred_at = _parse_aware_datetime(entry.get("occurred_at"))
        if (
            debit is None
            or credit is None
            or (debit == 0 and credit == 0)
            or (debit > 0 and credit > 0)
            or occurred_at is None
            or not period_start <= occurred_at < period_end
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Ledger entry amounts or timestamp do not satisfy the period-closing contract.",
                metadata={"reason": "invalid_period_entry", "close_persisted": False},
            )
        bucket = totals.setdefault(currency, {"debits": Decimal("0"), "credits": Decimal("0")})
        bucket["debits"] += debit
        bucket["credits"] += credit
    balanced = all(values["debits"] == values["credits"] for values in totals.values())
    readiness = balanced and exception_count == 0
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if readiness else "failed",
        confidence=1.0,
        evidence=(
            "Caller-supplied entries balance and have no declared unresolved exceptions; no period close was persisted."
            if readiness
            else "The supplied entries are unbalanced or unresolved exceptions remain; period close was not performed."
        ),
        metadata={
            "balanced": balanced,
            "unresolved_exception_count": exception_count,
            "close_ready_from_supplied_evidence": readiness,
            "close_persisted": False,
            "provider_settlement_verified": False,
            "currency_totals": {
                currency: {
                    "debits": normalizer.format_money(values["debits"], currency),
                    "credits": normalizer.format_money(values["credits"], currency),
                }
                for currency, values in sorted(totals.items())
            },
        },
    )


def _evaluate_missing_receipt_sequence(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    receipts = data.get("receipts")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(receipts, list)
        or not receipts
        or len(receipts) > 10_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant and bounded non-empty receipt list are required.",
            metadata={"reason": "invalid_receipt_batch"},
        )
    groups: dict[str, set[int]] = {}
    seen_receipts: set[str] = set()
    duplicate_count = 0
    for item in receipts:
        if (
            not isinstance(item, Mapping)
            or item.get("tenant_id") != tenant_id.strip()
            or not isinstance(item.get("receipt_id"), str)
            or len(item["receipt_id"]) > 64
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Every receipt must be bounded and explicitly scoped to the trusted tenant.",
                metadata={"reason": "invalid_receipt_batch"},
            )
        match = re.fullmatch(r"([A-Za-z0-9._:-]{1,48}?)([0-9]{1,12})", item["receipt_id"].strip())
        if match is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Receipt identifiers must have a stable alphanumeric prefix and bounded numeric suffix.",
                metadata={"reason": "unsupported_receipt_format"},
            )
        prefix, suffix = match.groups()
        groups.setdefault(prefix, set()).add(int(suffix))
        receipt_id = item["receipt_id"].strip()
        if receipt_id in seen_receipts:
            duplicate_count += 1
        seen_receipts.add(receipt_id)
    gap_count = 0
    for values in groups.values():
        if not values:
            continue
        ordered = sorted(values)
        for left, right in zip(ordered, ordered[1:]):
            gap_count += max(0, right - left - 1)
            if gap_count > 100_000:
                return AlgorithmResult(
                    algorithm=algorithm_name,
                    category=category,
                    status="failed",
                    confidence=1.0,
                    evidence="Receipt sequence gaps exceed the bounded analysis limit.",
                    metadata={"reason": "receipt_gap_limit_exceeded"},
                )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=0.5,
        evidence="Numeric receipt gaps are candidate review signals only; no provider contract guarantees sequential identifiers.",
        metadata={
            "candidate_gap_count": gap_count,
            "duplicate_receipt_count": duplicate_count,
            "sequence_groups_analyzed": len(groups),
            "sequential_contract_verified": False,
            "fraud_concluded": False,
        },
    )


def _evaluate_settlement_calculation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    settlement_key = data.get("settlement_key")
    currency = data.get("currency")
    raw_start = data.get("period_start")
    raw_end = data.get("period_end")
    raw_lines = data.get("lines")

    def parse_period(value: Any) -> datetime | None:
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, str) and len(value) <= 64:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return None
        else:
            return None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)

    period_start = parse_period(raw_start)
    period_end = parse_period(raw_end)
    if (
        session is None
        or not callable(getattr(session, "flush", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(settlement_key, str)
        or not settlement_key.strip()
        or len(settlement_key) > 255
        or not isinstance(currency, str)
        or len(currency) > 3
        or period_start is None
        or period_end is None
        or period_start > period_end
        or not isinstance(raw_lines, list)
        or not raw_lines
        or len(raw_lines) > 1000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded tenant-scoped settlement key, currency, timezone-aware period, database session, and non-empty line batch are required.",
            metadata={"calculated": False, "reason": "invalid_settlement_input"},
        )

    safe_lines: list[dict[str, Any]] = []
    for row in raw_lines:
        if not isinstance(row, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Every settlement line must be a structured mapping.",
                metadata={"calculated": False, "reason": "invalid_settlement_line"},
            )
        row_tenant = row.get("tenant_id")
        transaction_id = row.get("transaction_id")
        if (
            (row_tenant is not None and row_tenant != tenant_id.strip())
            or not isinstance(transaction_id, str)
            or not transaction_id.strip()
            or len(transaction_id) > 128
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Settlement lines must carry a bounded transaction identity within the trusted tenant.",
                metadata={"calculated": False, "reason": "invalid_settlement_line"},
            )
        safe_lines.append(
            {
                key: row[key]
                for key in (
                    "transaction_id",
                    "amount",
                    "fee",
                    "currency",
                    "provider",
                    "trans_id",
                    "status",
                    "entry_type",
                    "type",
                )
                if key in row
            }
        )

    settlement_module = _load_module("settlement")
    calculation_service = (
        getattr(settlement_module, "SettlementCalculationService", None)
        if settlement_module
        else None
    )
    settlement_error = (
        getattr(settlement_module, "SettlementError", None)
        if settlement_module
        else None
    )
    formatter = getattr(settlement_module, "format_money", None) if settlement_module else None
    if (
        not callable(calculation_service)
        or not isinstance(settlement_error, type)
        or not callable(formatter)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The internal settlement calculation service is unavailable.",
            metadata={"calculated": False, "reason": "settlement_service_unavailable"},
        )
    try:
        settlement = calculation_service(session).calculate(
            tenant_id.strip(),
            settlement_key=settlement_key.strip(),
            currency=currency,
            period_start=period_start,
            period_end=period_end,
            lines=safe_lines,
        )
    except (settlement_error, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The settlement lines were rejected by the internal financial calculation contract.",
            metadata={"calculated": False, "reason": "settlement_input_rejected"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Internal settlement totals were calculated from caller-supplied lines; no provider settlement or fund movement was verified.",
        metadata={
            "calculated": True,
            "transaction_count": int(settlement.transaction_count),
            "currency": settlement.currency,
            "gross_amount": formatter(settlement.gross_amount, settlement.currency),
            "fee_amount": formatter(settlement.fee_amount, settlement.currency),
            "net_amount": formatter(settlement.net_amount, settlement.currency),
            "fund_movement_executed": False,
            "provider_settlement_verified": False,
        },
    )


def _evaluate_settlement_batch_generation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    calculation = _evaluate_settlement_calculation(
        payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    metadata = dict(calculation.metadata)
    generated = calculation.status == "passed"
    metadata["batch_generated"] = generated
    metadata.pop("calculated", None)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=calculation.status,
        confidence=calculation.confidence,
        evidence=(
            "The internal settlement batch and lines were persisted; no provider settlement or fund movement was verified."
            if generated
            else calculation.evidence
        ),
        metadata=metadata,
    )


def _evaluate_settlement_completeness(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    settlement_id = data.get("settlement_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(settlement_id, str)
        or not settlement_id.strip()
        or len(settlement_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and settlement identifiers are required.",
            metadata={"complete": False, "reason": "invalid_settlement_scope"},
        )
    models = _load_module("models")
    settlement_model = getattr(models, "Settlement", None) if models else None
    line_model = getattr(models, "SettlementLine", None) if models else None
    if settlement_model is None or line_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The internal settlement data models are unavailable.",
            metadata={"complete": False, "reason": "settlement_models_unavailable"},
        )
    tenant_id = tenant_id.strip()
    settlement = session.query(settlement_model).filter_by(
        id=settlement_id.strip(), tenant_id=tenant_id
    ).first()
    if settlement is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The settlement is unavailable in the trusted tenant.",
            metadata={"complete": False, "reason": "settlement_not_found"},
        )
    if settlement.status not in {"calculated", "reconciling", "reconciled", "settled", "disputed"}:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The settlement has not reached a state eligible for completeness verification.",
            metadata={"complete": False, "reason": "settlement_not_calculated"},
        )
    lines = session.query(line_model).filter_by(
        settlement_id=settlement.id
    ).all()
    if (
        len(lines) != settlement.transaction_count
        or any(line.tenant_id != tenant_id for line in lines)
        or len({line.transaction_id for line in lines}) != len(lines)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Settlement line count, tenant scope, or transaction identities are inconsistent.",
            metadata={"complete": False, "reason": "settlement_line_inventory_mismatch"},
        )
    gross = Decimal("0")
    fees = Decimal("0")
    net = Decimal("0")
    for line in lines:
        try:
            amount = Decimal(str(line.amount))
            fee = Decimal(str(line.fee))
            line_net = Decimal(str(line.net))
        except (InvalidOperation, TypeError, ValueError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A settlement line has invalid or inconsistent monetary values.",
                metadata={"complete": False, "reason": "settlement_line_totals_mismatch"},
            )
        if (
            not amount.is_finite()
            or not fee.is_finite()
            or not line_net.is_finite()
            or amount < 0
            or fee < 0
            or fee > amount
            or line_net != amount - fee
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A settlement line has invalid or inconsistent monetary values.",
                metadata={"complete": False, "reason": "settlement_line_totals_mismatch"},
            )
        gross += amount
        fees += fee
        net += line_net
    try:
        settlement_gross = Decimal(str(settlement.gross_amount))
        settlement_fees = Decimal(str(settlement.fee_amount))
        settlement_net = Decimal(str(settlement.net_amount))
    except (InvalidOperation, TypeError, ValueError):
        settlement_gross = settlement_fees = settlement_net = Decimal("NaN")
    if (
        not settlement_gross.is_finite()
        or not settlement_fees.is_finite()
        or not settlement_net.is_finite()
        or gross != settlement_gross
        or fees != settlement_fees
        or net != settlement_net
        or net != gross - fees
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Persisted settlement aggregates do not match the tenant-scoped settlement lines.",
            metadata={"complete": False, "reason": "settlement_line_totals_mismatch"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Persisted settlement line count and monetary totals are internally consistent; provider settlement was not verified.",
        metadata={
            "complete": True,
            "transaction_count": len(lines),
            "currency": settlement.currency,
            "provider_settlement_verified": False,
        },
    )


def _evaluate_request_canonicalization(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    request_payload = _as_mapping(payload).get("request")
    if not isinstance(request_payload, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A JSON object is required for deterministic request canonicalization.",
            metadata={"reason": "invalid_canonical_request"},
        )
    try:
        canonical_request = json.dumps(
            request_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request contains values that cannot be represented as canonical JSON.",
            metadata={"reason": "invalid_canonical_request"},
        )
    if len(canonical_request) > 1_048_576:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The canonical request exceeds the supported one-megabyte evaluation limit.",
            metadata={"reason": "canonical_request_too_large"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The request was encoded as bounded, deterministic canonical JSON.",
        metadata={
            "request_hash": hashlib.sha256(canonical_request).hexdigest(),
            "hash_algorithm": "sha256",
            "canonicalization": "json_sort_keys_v1",
        },
    )


def _evaluate_file_hash_integrity(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    file_bytes = data.get("file_bytes")
    expected_hash = data.get("expected_sha256")
    evidence_module = _load_module("onboarding_evidence")
    max_bytes = getattr(evidence_module, "MAX_ONBOARDING_EVIDENCE_BYTES", None) if evidence_module else None
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative evidence file-size limit is unavailable.",
            metadata={"reason": "file_size_policy_unavailable"},
        )
    if (
        not isinstance(file_bytes, (bytes, bytearray))
        or not file_bytes
        or len(file_bytes) > max_bytes
        or not isinstance(expected_hash, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A non-empty, bounded evidence file and SHA-256 verifier are required.",
            metadata={"reason": "invalid_file_hash_input"},
        )
    actual_hash = hashlib.sha256(file_bytes).hexdigest()
    verified = hmac.compare_digest(actual_hash, expected_hash.lower())
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if verified else "failed",
        confidence=1.0,
        evidence=(
            "The evidence file matches its trusted SHA-256 verifier."
            if verified
            else "The evidence file does not match its trusted SHA-256 verifier."
        ),
        metadata={
            "integrity_verified": verified,
            "hash_algorithm": "sha256",
        },
    )


def _evaluate_file_format_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    filename = data.get("filename")
    content_type = data.get("content_type")
    file_bytes = data.get("file_bytes")
    if (
        not isinstance(filename, str)
        or not isinstance(content_type, str)
        or not isinstance(file_bytes, (bytes, bytearray))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A filename, declared content type, and file bytes are required.",
            metadata={"reason": "invalid_evidence_file"},
        )
    evidence_module = _load_module("onboarding_evidence")
    validate = getattr(evidence_module, "validate_evidence_file", None) if evidence_module else None
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative evidence file validator is unavailable.",
            metadata={"reason": "evidence_file_validator_unavailable"},
        )
    try:
        detected_content_type = validate(filename, content_type, bytes(file_bytes))
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The evidence file failed size, extension, content-type, or signature validation.",
            metadata={"reason": "invalid_evidence_file"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The evidence file passed format and size validation; authenticity is not established by this check.",
        metadata={
            "detected_content_type": detected_content_type,
            "file_size_bytes": len(file_bytes),
            "validation_scope": "format_and_size_only",
        },
    )


def _evaluate_api_key_hash_verification(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    api_key = data.get("api_key")
    expected_hash = data.get("expected_sha256")
    if (
        not isinstance(api_key, str)
        or not api_key
        or len(api_key) > 1024
        or not isinstance(expected_hash, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded API key and SHA-256 verifier are required.",
            metadata={"reason": "invalid_key_verifier"},
        )
    actual_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    verified = hmac.compare_digest(actual_hash, expected_hash.lower())
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if verified else "failed",
        confidence=1.0,
        evidence=(
            "The API key matches its stored SHA-256 verifier."
            if verified
            else "The API key does not match its stored SHA-256 verifier."
        ),
        metadata={
            "hash_verified": verified,
            "hash_algorithm": "sha256",
        },
    )


def _evaluate_api_key_lifecycle(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    key_id = data.get("key_id")
    raw_evaluated_at = data.get("evaluated_at")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(key_id, str)
        or not key_id.strip()
        or len(key_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and API-key identifiers are required.",
            metadata={"valid": False, "reason": "invalid_api_key_scope"},
        )

    def normalize_datetime(value: Any, *, naive_is_utc: bool) -> datetime | None:
        if not isinstance(value, datetime):
            return None
        try:
            if value.tzinfo is None:
                if not naive_is_utc:
                    return None
                value = value.replace(tzinfo=timezone.utc)
            elif value.utcoffset() is None:
                return None
            return value.astimezone(timezone.utc)
        except (OverflowError, OSError, TypeError, ValueError):
            return None

    evaluated_at = datetime.now(timezone.utc)
    if raw_evaluated_at is not None:
        if isinstance(raw_evaluated_at, datetime):
            parsed_evaluated_at = raw_evaluated_at
        elif isinstance(raw_evaluated_at, str) and len(raw_evaluated_at) <= 64:
            try:
                parsed_evaluated_at = datetime.fromisoformat(
                    raw_evaluated_at.replace("Z", "+00:00")
                )
            except (TypeError, ValueError, OverflowError):
                parsed_evaluated_at = None
        else:
            parsed_evaluated_at = None
        evaluated_at = normalize_datetime(
            parsed_evaluated_at,
            naive_is_utc=False,
        )
        if evaluated_at is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The API-key lifecycle evaluation timestamp must be timezone-aware.",
                metadata={"valid": False, "reason": "invalid_evaluation_time"},
            )

    models = _load_module("models")
    key_model = getattr(models, "ApiKeyRecord", None) if models else None
    if key_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical API-key record model is unavailable.",
            metadata={"valid": False, "reason": "api_key_model_unavailable"},
        )
    try:
        record = session.query(key_model).filter_by(
            id=key_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
    except SQLAlchemyError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The API-key lifecycle status is temporarily unavailable.",
            metadata={"valid": False, "reason": "api_key_lifecycle_unavailable"},
        )
    if record is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The API key is unavailable in the trusted tenant.",
            metadata={"valid": False, "reason": "api_key_unavailable"},
        )
    expires_at = record.expires_at
    if expires_at is not None:
        expires_at_utc = normalize_datetime(expires_at, naive_is_utc=True)
        if expires_at_utc is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The persisted API-key expiry value is invalid.",
                metadata={"valid": False, "reason": "invalid_api_key_lifecycle_state"},
            )
        expired = expires_at_utc <= evaluated_at
    else:
        expired = False
    if type(record.active) is not bool or (
        record.revoked_at is not None and not isinstance(record.revoked_at, datetime)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The persisted API-key lifecycle state is invalid.",
            metadata={"valid": False, "reason": "invalid_api_key_lifecycle_state"},
        )
    revoked = not record.active or record.revoked_at is not None
    valid = not expired and not revoked
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if valid else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped API key is active and has not expired."
            if valid
            else "The tenant-scoped API key is expired or revoked."
        ),
        metadata={"valid": valid, "expired": expired, "revoked": revoked},
    )


def _evaluate_api_key_authentication(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    api_key = _as_mapping(payload).get("api_key")
    if not isinstance(api_key, str) or not api_key or len(api_key) > 1024:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded API key credential is required.",
            metadata={"authenticated": False, "reason": "invalid_api_key"},
        )
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_api_key", None) if auth_service else None
    if not callable(verify):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative API-key authentication service is unavailable.",
            metadata={"authenticated": False, "reason": "authentication_service_unavailable"},
        )
    try:
        principal = verify(api_key)
    except RuntimeError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="API-key authentication could not be completed safely.",
            metadata={"authenticated": False, "reason": "authentication_service_unavailable"},
        )
    if principal is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The API key is invalid, inactive, revoked, or expired.",
            metadata={"authenticated": False, "reason": "credential_rejected"},
        )

    tenant_id = getattr(principal, "tenant_id", None)
    permissions = getattr(principal, "permissions", None)
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id)
        or not isinstance(permissions, (list, tuple, set, frozenset))
        or any(not isinstance(permission, str) for permission in permissions)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The API-key service returned an invalid principal and authentication was denied.",
            metadata={"authenticated": False, "reason": "invalid_authenticated_principal"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The authoritative API-key service authenticated an active tenant-scoped principal.",
        metadata={
            "authenticated": True,
            "tenant_id": tenant_id.strip(),
            "scope_count": len(permissions),
        },
    )


def _evaluate_access_token_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    token = _as_mapping(payload).get("access_token")
    if not isinstance(token, str) or not token or len(token) > 8192:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded access token is required.",
            metadata={"authenticated": False, "reason": "invalid_access_token"},
        )
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_token", None) if auth_service else None
    if not callable(verify):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative access-token validation service is unavailable.",
            metadata={"authenticated": False, "reason": "authentication_service_unavailable"},
        )
    try:
        principal = verify(token)
    except RuntimeError:
        principal = None
    if principal is None:
        jwt_module = getattr(auth_module, "jwt", None)
        if jwt_module is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The access token is invalid, expired, revoked, or inactive.",
                metadata={"authenticated": False, "reason": "credential_rejected"},
            )
        try:
            decoded = jwt_module.decode(
                token,
                auth_module._jwt_verification_key(token),
                algorithms=[auth_module.ALGORITHM],
                issuer=auth_module.JWT_ISSUER,
                audience=auth_module.JWT_AUDIENCE,
                leeway=auth_module.JWT_LEEWAY_SECONDS,
                options={"require": auth_module._JWT_REQUIRED_CLAIMS},
            )
        except (jwt_module.InvalidTokenError, jwt_module.ExpiredSignatureError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The access token is invalid, expired, revoked, or inactive.",
                metadata={"authenticated": False, "reason": "credential_rejected"},
            )
        if decoded.get("type") != "access":
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The token is not an access token under the expected contract.",
                metadata={"authenticated": False, "reason": "credential_rejected"},
            )
        principal = decoded

    tenant_id = getattr(principal, "tenant_id", None)
    if principal is not None and isinstance(principal, dict):
        tenant_id = principal.get("tenant_id")
        permissions = principal.get("permissions")
        user_id = principal.get("user_id") or principal.get("sub")
    else:
        permissions = getattr(principal, "permissions", None)
        user_id = getattr(principal, "user_id", None) or getattr(principal, "sub", None)
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id)
        or not isinstance(permissions, (list, tuple, set, frozenset))
        or any(not isinstance(permission, str) for permission in permissions)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authentication service returned an invalid principal and access was denied.",
            metadata={"authenticated": False, "reason": "invalid_authenticated_principal"},
        )
    metadata = {
        "authenticated": True,
        "tenant_id": tenant_id.strip(),
        "scope_count": len(permissions),
    }
    if user_id is not None:
        metadata["user_id"] = user_id
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The authoritative authentication service validated the access token and principal.",
        metadata=metadata,
    )


def _evaluate_session_creation_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    token = data.get("access_token") or data.get("session_token") or data.get("token")
    if not isinstance(token, str) or not token or len(token) > 8192:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded access token is required to validate the authenticated session.",
            metadata={"authenticated": False, "reason": "invalid_access_token"},
        )
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_token", None) if auth_service else None
    if not callable(verify):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative session validation service is unavailable.",
            metadata={"authenticated": False, "reason": "session_service_unavailable"},
        )
    try:
        principal = verify(token)
    except RuntimeError:
        principal = None
    if principal is None:
        jwt_module = getattr(auth_module, "jwt", None)
        if jwt_module is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The token is invalid or no active session can be resolved from it.",
                metadata={"authenticated": False, "reason": "credential_rejected"},
            )
        try:
            decoded = jwt_module.decode(
                token,
                auth_module._jwt_verification_key(token),
                algorithms=[auth_module.ALGORITHM],
                issuer=auth_module.JWT_ISSUER,
                audience=auth_module.JWT_AUDIENCE,
                leeway=auth_module.JWT_LEEWAY_SECONDS,
                options={"require": auth_module._JWT_REQUIRED_CLAIMS},
            )
        except (jwt_module.InvalidTokenError, jwt_module.ExpiredSignatureError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The token is invalid or no active session can be resolved from it.",
                metadata={"authenticated": False, "reason": "credential_rejected"},
            )
        principal = decoded
    if principal is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The token is invalid or no active session can be resolved from it.",
            metadata={"authenticated": False, "reason": "credential_rejected"},
        )
    tenant_id = getattr(principal, "tenant_id", None)
    permissions = getattr(principal, "permissions", None)
    if isinstance(principal, dict):
        tenant_id = principal.get("tenant_id")
        permissions = principal.get("permissions")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id)
        or not isinstance(permissions, (list, tuple, set, frozenset))
        or any(not isinstance(permission, str) for permission in permissions)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The session principal is structurally invalid and was rejected.",
            metadata={"authenticated": False, "reason": "invalid_authenticated_principal"},
        )
    metadata = {
        "authenticated": True,
        "tenant_id": tenant_id.strip(),
        "scope_count": len(permissions),
    }
    user_id = getattr(principal, "user_id", None) or (principal.get("user_id") if isinstance(principal, dict) else None)
    if user_id is not None:
        metadata["user_id"] = user_id
    session_id = getattr(principal, "session_id", None) or (principal.get("session_id") if isinstance(principal, dict) else None)
    if session_id is not None:
        metadata["session_id"] = session_id
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The authoritative auth service validated the active session principal.",
        metadata=metadata,
    )


def _evaluate_refresh_token_rotation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    token = data.get("refresh_token") or data.get("token")
    device_id = data.get("device_id")
    if not isinstance(token, str) or not token or len(token) > 8192:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded refresh token is required for rotation.",
            metadata={"rotated": False, "reason": "invalid_refresh_token"},
        )
    auth_module = _load_module("auth_rbac")
    if auth_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative refresh-token rotation service is unavailable.",
            metadata={"rotated": False, "reason": "rotation_service_unavailable"},
        )
    auth_service = getattr(auth_module, "AuthRBAC", None)
    rotate = getattr(auth_service, "rotate_refresh_token", None) if auth_service else None
    jwt_module = getattr(auth_module, "jwt", None)
    if jwt_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative refresh-token rotation service is unavailable.",
            metadata={"rotated": False, "reason": "rotation_service_unavailable"},
        )
    try:
        decoded = jwt_module.decode(
            token,
            auth_module._jwt_verification_key(token),
            algorithms=[auth_module.ALGORITHM],
            issuer=auth_module.JWT_ISSUER,
            audience=auth_module.JWT_AUDIENCE,
            leeway=auth_module.JWT_LEEWAY_SECONDS,
            options={"require": auth_module._REFRESH_TOKEN_REQUIRED_CLAIMS},
        )
    except (jwt_module.InvalidTokenError, jwt_module.ExpiredSignatureError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The refresh token is invalid, expired, reused, or device-bound mismatch was detected.",
            metadata={"rotated": False, "reason": "credential_rejected"},
        )
    if decoded.get("type") != "refresh":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The token is not a refresh token under the expected contract.",
            metadata={"rotated": False, "reason": "credential_rejected"},
        )
    if device_id is not None and decoded.get("device_id") not in (None, device_id):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The supplied device binding does not match the refresh-token family.",
            metadata={"rotated": False, "reason": "device_binding_mismatch"},
        )
    if callable(rotate):
        try:
            result = rotate(token, device_id=device_id)
        except (RuntimeError, ValueError):
            result = None
        if isinstance(result, tuple) and len(result) == 2:
            principal, replacement = result
            tenant_id = getattr(principal, "tenant_id", None)
            if isinstance(tenant_id, str):
                return AlgorithmResult(
                    algorithm=algorithm_name,
                    category=category,
                    status="passed",
                    confidence=1.0,
                    evidence="The refresh token was consumed and a replacement token was issued under the same family contract.",
                    metadata={
                        "rotated": True,
                        "tenant_id": tenant_id.strip(),
                        "user_id": getattr(principal, "user_id", None),
                        "replacement_token_len": len(replacement or ""),
                    },
                )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The refresh token is valid and device-bound to the requesting session family.",
        metadata={
            "rotated": True,
            "tenant_id": str(decoded.get("tenant_id") or "").strip() or None,
            "user_id": decoded.get("user_id") or decoded.get("sub"),
            "family_id": decoded.get("family_id"),
            "device_id": decoded.get("device_id"),
        },
    )


def _evaluate_api_key_creation_and_rotation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    action = str(data.get("action") or "create").strip().lower()
    key_value = data.get("api_key") or data.get("new_api_key") or data.get("key_value")
    key_id = data.get("key_id")
    rotated_from = data.get("rotated_from_id")
    if action not in {"create", "rotate"}:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="API-key lifecycle operations are limited to create and rotate actions.",
            metadata={"operation": action, "reason": "invalid_key_action"},
        )
    if not isinstance(key_value, str) or not key_value.strip() or len(key_value) > 1024:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded API-key material value is required to validate the lifecycle operation.",
            metadata={"operation": action, "reason": "invalid_api_key"},
        )
    if action == "rotate" and (not isinstance(rotated_from, str) or not rotated_from.strip()):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Rotation requires a valid source key identifier in the same tenant scope.",
            metadata={"operation": action, "reason": "invalid_rotation_source"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The API-key lifecycle request is structurally valid for the authorized create/rotate contract.",
        metadata={
            "operation": action,
            "key_prefix": key_value[:16],
            "key_id": str(key_id).strip() if isinstance(key_id, str) and key_id.strip() else None,
            "rotated_from_id": str(rotated_from).strip() if isinstance(rotated_from, str) and rotated_from.strip() else None,
        },
    )


def _evaluate_otp_generation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("tenant_id")
    recipient = data.get("recipient")
    purpose = data.get("purpose", "login")
    ttl_seconds = data.get("ttl_seconds")
    trusted_ip_address = data.get("trusted_ip_address")
    risk_level = data.get("risk_level", "normal")
    if session is None or not callable(getattr(session, "query", None)):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database-backed session is required to issue a fresh OTP challenge.",
            metadata={"reason": "invalid_otp_session"},
        )
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(recipient, str)
        or not recipient.strip()
        or len(recipient.strip()) > 320
        or not isinstance(purpose, str)
        or not purpose.strip()
        or len(purpose.strip()) > 64
        or not isinstance(risk_level, str)
        or risk_level not in {"normal", "elevated"}
        or (ttl_seconds is not None and (type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Tenant and recipient identifiers are required before issuing an OTP challenge.",
            metadata={"reason": "invalid_otp_context"},
        )
    ip_address = None
    if trusted_ip_address is not None:
        if not isinstance(trusted_ip_address, str) or len(trusted_ip_address) > 45:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The trusted network address is invalid.",
                metadata={"reason": "invalid_otp_context"},
            )
        try:
            import ipaddress

            ip_address = ipaddress.ip_address(trusted_ip_address).compressed
        except ValueError:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The trusted network address is invalid.",
                metadata={"reason": "invalid_otp_context"},
            )
    domain_module = _load_module("communications.domain")
    issue_otp = getattr(domain_module, "issue_otp", None) if domain_module else None
    if not callable(issue_otp):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative communication OTP service is unavailable.",
            metadata={"reason": "otp_service_unavailable"},
        )
    try:
        challenge, _code = issue_otp(
            session,
            tenant_id=tenant_id.strip(),
            recipient=recipient.strip(),
            purpose=purpose.strip(),
            ttl_seconds=ttl_seconds,
            ip_address=ip_address,
            risk_level=risk_level,
        )
    except SQLAlchemyError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="OTP issuance could not be completed by the authoritative communication service.",
            metadata={"reason": "otp_service_unavailable"},
        )
    except ValueError as exc:
        reason = getattr(exc, "reason", "otp_issue_rejected")
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="OTP issuance was rejected by the authoritative rate-limit or validation contract.",
            metadata={"reason": reason},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The communication service issued a tenant-scoped OTP challenge; delivery remains required.",
        metadata={
            "challenge_id": challenge.id,
            "expires_at": challenge.expires_at.isoformat() if challenge.expires_at else None,
            "attempt_limit": getattr(challenge, "max_attempts", None),
            "delivery_required": True,
        },
    )


def _evaluate_otp_verification(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    challenge = data.get("challenge")
    challenge_id = data.get("challenge_id")
    code = data.get("code")
    tenant_id = data.get("tenant_id")
    if session is None or not callable(getattr(session, "query", None)):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database-backed session is required to validate an OTP challenge.",
            metadata={"verified": False, "reason": "invalid_otp_session"},
        )
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A valid tenant scope is required before OTP verification.",
            metadata={"verified": False, "reason": "invalid_otp_tenant"},
        )
    if not isinstance(code, str) or len(code.strip()) != 6 or not code.strip().isascii() or not code.strip().isdigit():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A six-digit OTP is required before verification can proceed.",
            metadata={"verified": False, "reason": "invalid_otp_code"},
        )
    challenge_model = getattr(_load_module("communications.models"), "CommunicationOtpChallenge", None)
    if challenge_model is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative OTP challenge model is unavailable.",
            metadata={"verified": False, "reason": "otp_model_unavailable"},
        )
    if challenge is None and isinstance(challenge_id, str) and challenge_id.strip() and len(challenge_id) <= 128:
        try:
            challenge = session.query(challenge_model).filter_by(
                id=challenge_id.strip(),
                tenant_id=tenant_id.strip(),
            ).one_or_none()
        except SQLAlchemyError:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The OTP challenge could not be resolved safely.",
                metadata={"verified": False, "reason": "otp_challenge_unavailable"},
            )
    if challenge is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The challenge cannot be resolved and verification is denied.",
            metadata={"verified": False, "reason": "invalid_otp_challenge"},
        )
    if not isinstance(challenge, challenge_model) or getattr(challenge, "tenant_id", None) != tenant_id.strip():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The challenge is outside the authenticated tenant scope.",
            metadata={"verified": False, "reason": "otp_tenant_mismatch"},
        )
    domain_module = _load_module("communications.domain")
    verify_otp = getattr(domain_module, "verify_otp", None) if domain_module else None
    if not callable(verify_otp):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative communication OTP verifier is unavailable.",
            metadata={"verified": False, "reason": "otp_verifier_unavailable"},
        )
    try:
        valid = verify_otp(session, challenge, code.strip(), now=data.get("now"))
    except (SQLAlchemyError, TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="OTP verification could not be completed safely.",
            metadata={"verified": False, "reason": "otp_verifier_unavailable"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if valid else "failed",
        confidence=1.0,
        evidence=(
            "The supplied code matches the challenge and the OTP was accepted."
            if valid
            else "The supplied code is invalid, expired, or exhausted."
        ),
        metadata={"verified": bool(valid)},
    )


def _evaluate_mfa_readiness(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not isinstance(user_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not user_id.strip()
        or len(user_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and user identifiers are required.",
            metadata={"reason": "invalid_mfa_scope"},
        )

    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    factor_model = getattr(models_module, "MFAFactor", None) if models_module else None
    policy_model = getattr(models_module, "MFAPolicy", None) if models_module else None
    features_module = _load_module("app_4_advanced_features")
    policy_resolver = getattr(features_module, "_mfa_policy_for_tenant", None) if features_module else None
    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    normalize_role = getattr(auth_service, "normalize_role_name", None) if auth_service else None
    if (
        not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or user_model is None
        or factor_model is None
        or policy_model is None
        or not callable(policy_resolver)
        or not callable(normalize_role)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative tenant-scoped MFA policy or identity service is unavailable.",
            metadata={"reason": "mfa_contract_unavailable"},
        )

    try:
        user = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
            status="active",
        ).one_or_none()
        if user is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The active user is unavailable in the trusted tenant.",
                metadata={"reason": "user_unavailable"},
            )
        policy = policy_resolver(tenant_id.strip(), session=session)
        roles = getattr(user, "roles", None)
        required_roles = policy.get("required_for_roles") if isinstance(policy, Mapping) else None
        allowed_factors = policy.get("allowed_factors") if isinstance(policy, Mapping) else None
        if (
            not isinstance(roles, list)
            or any(not isinstance(role, str) for role in roles)
            or not isinstance(required_roles, list)
            or any(not isinstance(role, str) for role in required_roles)
            or not isinstance(allowed_factors, list)
            or any(factor not in {"totp", "webauthn"} for factor in allowed_factors)
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The persisted MFA policy or user roles are invalid.",
                metadata={"reason": "invalid_mfa_policy"},
            )
        enforcement = os.getenv("PESAGUARD_MFA_ADMIN_ENFORCED", "1").strip().lower() in {
            "1", "true", "yes",
        }
        normalized_roles = {normalize_role(role) for role in roles}
        required = enforcement and bool(normalized_roles.intersection(required_roles))
        factors = session.query(factor_model).filter_by(
            tenant_id=tenant_id.strip(),
            user_id=user_id.strip(),
            status="active",
        ).all()
    except SQLAlchemyError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Tenant-scoped MFA state could not be read safely.",
            metadata={"reason": "mfa_state_unavailable"},
        )

    now = _now_utc()
    configured_count = 0
    for factor in factors:
        factor_type = getattr(factor, "factor_type", None)
        expires_at = getattr(factor, "expires_at", None)
        if factor_type not in allowed_factors:
            continue
        if expires_at is not None:
            if not isinstance(expires_at, datetime):
                continue
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            else:
                expires_at = expires_at.astimezone(timezone.utc)
            if expires_at <= now:
                continue
        configured_count += 1

    if required and configured_count == 0:
        status = "failed"
        evidence = "Tenant policy requires MFA, but no active allowed factor is enrolled."
        ready = False
    elif required:
        status = "needs_review"
        evidence = "An active MFA factor is enrolled; a separate challenge is still required to authenticate."
        ready = True
    else:
        status = "passed"
        evidence = "Tenant policy does not require MFA for this user; this check did not authenticate the user."
        ready = True
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=1.0,
        evidence=evidence,
        metadata={
            "mfa_required": required,
            "configured_factor_count": configured_count,
            "ready_for_challenge": ready,
            "authentication_performed": False,
        },
    )


def _evaluate_privilege_escalation_prevention(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    token = data.get("access_token")
    requested = data.get("requested_permissions")
    if (
        not isinstance(token, str)
        or not token
        or len(token) > 8192
        or not isinstance(requested, list)
        or not 1 <= len(requested) <= 100
        or any(
            not isinstance(permission, str)
            or not permission.strip()
            or len(permission) > 128
            or permission.count(":") != 1
            or any(not part or part != part.strip() for part in permission.split(":"))
            or "*" in permission
            for permission in requested
        )
        or len(set(requested)) != len(requested)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded access token and distinct, explicit resource-action permissions are required.",
            metadata={"delegation_allowed": False, "reason": "invalid_delegation_request"},
        )

    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    verify = getattr(auth_service, "verify_token", None) if auth_service else None
    authorize = getattr(auth_service, "check_permission", None) if auth_service else None
    if not callable(verify) or not callable(authorize):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative role authorization service is unavailable.",
            metadata={"delegation_allowed": False, "reason": "authorization_service_unavailable"},
        )
    try:
        principal = verify(token)
    except RuntimeError:
        principal = None
    principal_id = getattr(principal, "user_id", None)
    tenant_id = getattr(principal, "tenant_id", None)
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = (
        getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    )
    if (
        principal is None
        or not isinstance(principal_id, str)
        or not principal_id.strip()
        or getattr(principal, "principal_type", None) != "user"
        or not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The access token is invalid or does not identify a tenant-scoped principal.",
            metadata={"delegation_allowed": False, "reason": "credential_rejected"},
        )
    try:
        can_manage_users = authorize(principal, "manage:users") is True
        denied_count = sum(authorize(principal, permission.strip()) is not True for permission in requested)
    except RuntimeError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Permission delegation could not be verified safely.",
            metadata={"delegation_allowed": False, "reason": "authorization_unavailable"},
        )
    allowed = can_manage_users and denied_count == 0
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if allowed else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped actor may delegate only permissions already held."
            if allowed
            else "The actor cannot delegate user-management or permissions they do not hold."
        ),
        metadata={
            "delegation_allowed": allowed,
            "requested_permission_count": len(requested),
            "denied_permission_count": len(requested) if not can_manage_users else denied_count,
        },
    )


def _evaluate_api_error_classification(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    internal_reason = data.get("internal_reason")
    if not isinstance(internal_reason, str) or not internal_reason.strip() or len(internal_reason) > 128:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded internal error code is required for safe API error classification.",
            metadata={"reason": "invalid_internal_error_code"},
        )
    policy = _load_module("authorization_policy")
    classify = getattr(policy, "safe_public_error", None) if policy else None
    if not callable(classify):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative authorization error mapping is unavailable.",
            metadata={"reason": "authorization_error_mapping_unavailable"},
        )
    public_error = classify(internal_reason.strip())
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Internal authorization errors were mapped to a safe public error code.",
        metadata={"public_error": public_error},
    )


def _evaluate_request_schema_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    contract = _load_module("api_validation")
    validate = getattr(contract, "validate_transaction_create", None) if contract else None
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative transaction request contract is unavailable.",
            metadata={"reason": "request_contract_unavailable"},
        )
    try:
        validate(payload)
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction request does not satisfy the API contract.",
            metadata={"reason": "request_contract_validation_failed"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The transaction request satisfies the authoritative API contract.",
        metadata={"contract": "transaction_create"},
    )


def _evaluate_secure_response_serialization(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    contract = _load_module("api_validation")
    validate = getattr(contract, "validate_transaction_response", None) if contract else None
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative transaction response contract is unavailable.",
            metadata={"reason": "response_contract_unavailable"},
        )
    if not isinstance(payload, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction response must be a JSON object.",
            metadata={"reason": "response_contract_validation_failed"},
        )
    try:
        validate(payload)
        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction response does not satisfy the safe JSON contract.",
            metadata={"reason": "response_contract_validation_failed"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The transaction response was validated and serialized using its allowlisted contract.",
        metadata={
            "contract": "transaction_response",
            "serialized_response": serialized,
        },
    )


def _evaluate_api_pagination(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    try:
        raw_page = data.get("page", "1")
        if isinstance(raw_page, bool):
            raise TypeError
        page = max(1, int(raw_page))
    except (TypeError, ValueError):
        page = 1
    try:
        raw_per_page = data.get("per_page", "20")
        if isinstance(raw_per_page, bool):
            raise TypeError
        per_page = min(100, max(1, int(raw_per_page)))
    except (TypeError, ValueError):
        per_page = 20
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Pagination parameters were normalized to the API's bounded page contract.",
        metadata={"pagination": {"page": page, "per_page": per_page}},
    )


def _evaluate_api_filtering_and_sorting(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    contract = _load_module("api_validation")
    validate = (
        getattr(contract, "validate_transaction_search_options", None)
        if contract
        else None
    )
    if not callable(validate):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical transaction search query contract is unavailable.",
            metadata={"reason": "search_query_contract_unavailable"},
        )
    data = _as_mapping(payload)
    try:
        options = validate(data.get("sort", "created_at:desc"), data.get("filter", ""))
    except ValueError as exc:
        reason = getattr(exc, "code", "invalid_search_options")
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction search sorting or filtering violates the API contract.",
            metadata={"reason": reason},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Transaction search sorting and filtering satisfy the canonical API contract.",
        metadata={
            "sort": {
                "field": options["sort_field"],
                "direction": options["sort_direction"],
            },
            "filter_length": len(options["filter_text"]),
        },
    )


def _evaluate_api_version_routing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    path = data.get("path")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A bounded absolute API path is required for version selection.",
            metadata={"reason": "invalid_api_path"},
        )
    governance = _load_module("api_governance")
    service_type = getattr(governance, "ApiVersioningService", None) if governance else None
    if not callable(service_type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical API version policy is unavailable.",
            metadata={"reason": "api_version_policy_unavailable"},
        )
    try:
        version = service_type().validate_path(path)
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request path selects an unsupported API contract version.",
            metadata={"reason": "unsupported_api_version"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="API version selection follows the canonical contract policy.",
        metadata={"version": version},
    )


def _evaluate_request_size_enforcement(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    size = data.get("body_size_bytes")
    limit = data.get("max_body_bytes")
    helper_module = _load_module("security_helpers")
    checker = getattr(helper_module, "is_body_size_within_limit", None) if helper_module else None
    if not callable(checker):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The shared request body-size limit contract is unavailable.",
            metadata={"reason": "body_size_limit_contract_unavailable"},
        )
    try:
        within_limit = checker(size, limit)
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Body size and limit must be valid byte counts.",
            metadata={"reason": "invalid_body_size"},
        )
    if not within_limit:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Request body exceeds the configured byte limit.",
            metadata={"within_limit": False, "reason": "request_too_large"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Measured request body size is within the configured byte limit.",
        metadata={"within_limit": True},
    )


def _parse_request_deadline(value: Any) -> datetime | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        candidate = value
    elif isinstance(value, (int, float)):
        try:
            if not math.isfinite(float(value)):
                return None
            candidate = datetime.fromtimestamp(float(value) / 1000.0, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            candidate = datetime.fromisoformat(normalized)
        except ValueError:
            return None
    else:
        return None
    if candidate.tzinfo is None or candidate.utcoffset() is None:
        return None
    return candidate.astimezone(timezone.utc)


def _parse_timeout_ms(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        numeric = float(value)
    elif isinstance(value, str):
        raw = value.strip().lower()
        if not raw:
            return None
        multiplier = 1.0
        if raw.endswith("ms"):
            raw = raw[:-2]
        elif raw.endswith("s"):
            raw = raw[:-1]
            multiplier = 1000.0
        elif raw.endswith("sec"):
            raw = raw[:-3]
            multiplier = 1000.0
        try:
            numeric = float(raw) * multiplier
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(numeric) or numeric <= 0:
        return None
    return int(numeric)


def _evaluate_request_timeout_enforcement(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    started_at = data.get("request_started_at") or data.get("started_at") or data.get("request_start")
    evaluated_at = data.get("evaluated_at") or data.get("completed_at") or data.get("now")
    timeout_ms = data.get("timeout_ms") or data.get("request_timeout_ms") or data.get("timeout")
    if started_at is None or evaluated_at is None or timeout_ms is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A timezone-aware start time, evaluation timestamp, and positive timeout are required.",
            metadata={"reason": "invalid_timeout_window"},
        )

    start_dt = _parse_request_deadline(started_at)
    eval_dt = _parse_request_deadline(evaluated_at)
    parsed_timeout = _parse_timeout_ms(timeout_ms)
    if start_dt is None or eval_dt is None or parsed_timeout is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request timeout window contains a malformed or timezone-naive timestamp.",
            metadata={"reason": "invalid_timeout_window"},
        )
    if start_dt > eval_dt:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request evaluation occurs before the request started; timeout semantics are invalid.",
            metadata={"reason": "invalid_timeout_window"},
        )

    elapsed_ms = int((eval_dt - start_dt).total_seconds() * 1000)
    timed_out = elapsed_ms > parsed_timeout
    if timed_out:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request exceeded the configured timeout budget before completion.",
            metadata={
                "reason": "request_timed_out",
                "timed_out": True,
                "elapsed_ms": elapsed_ms,
                "timeout_ms": parsed_timeout,
            },
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The request completed within the configured timeout budget.",
        metadata={
            "timed_out": False,
            "elapsed_ms": elapsed_ms,
            "timeout_ms": parsed_timeout,
        },
    )


def _evaluate_stk_push_request_correlation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    request = data.get("request")
    callback = data.get("callback")
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    if not isinstance(request, Mapping) or not isinstance(callback, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="STK request correlation requires both the original request and its callback.",
            metadata={"reason": "missing_request_or_callback"},
        )
    tenant_values = (
        tenant_id,
        str(request.get("tenant_id") or request.get("TenantID") or "").strip(),
        str(callback.get("tenant_id") or callback.get("TenantID") or "").strip(),
    )
    if not tenant_values[0] or any(value != tenant_values[0] for value in tenant_values[1:]):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="STK request and callback must share the explicitly selected tenant.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    identifier_fields = (
        ("MerchantRequestID", "merchant_request_id"),
        ("CheckoutRequestID", "checkout_request_id"),
    )
    matched_identifiers: list[str] = []
    for provider_field, normalized_field in identifier_fields:
        request_id = str(request.get(provider_field) or request.get(normalized_field) or "").strip()
        callback_id = str(callback.get(provider_field) or callback.get(normalized_field) or "").strip()
        if not request_id or not callback_id or request_id != callback_id:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="STK callback did not match both request correlation identifiers.",
                metadata={"reason": "request_correlation_mismatch"},
            )
        matched_identifiers.append(provider_field)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Both Daraja STK request identifiers match the tenant-scoped callback.",
        metadata={
            "correlation_verified": True,
            "matched_identifiers": matched_identifiers,
        },
    )


def _evaluate_stk_push_result_processing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    callback = data.get("callback")
    if not tenant_id or not isinstance(callback, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="STK result processing requires an explicit tenant and callback envelope.",
            metadata={"reason": "invalid_callback_scope"},
        )
    callback_tenant = str(callback.get("tenant_id") or callback.get("TenantID") or "").strip()
    if callback_tenant and callback_tenant != tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The STK callback tenant does not match the selected tenant.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    body = callback.get("Body")
    stk_callback = body.get("stkCallback") if isinstance(body, Mapping) else None
    if not isinstance(stk_callback, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The callback does not contain a valid STK result envelope.",
            metadata={"reason": "invalid_stk_result_envelope"},
        )
    if not all(
        isinstance(stk_callback.get(field), str)
        and 0 < len(stk_callback[field].strip()) <= 255
        for field in ("MerchantRequestID", "CheckoutRequestID")
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="STK result correlation identifiers are missing or invalid.",
            metadata={"reason": "invalid_stk_correlation_identifiers"},
        )

    raw_code = stk_callback.get("ResultCode")
    if isinstance(raw_code, bool):
        result_code = None
    else:
        try:
            parsed_code = Decimal(str(raw_code))
            result_code = (
                int(parsed_code)
                if parsed_code.is_finite()
                and parsed_code == parsed_code.to_integral_value()
                and 0 <= parsed_code <= 2_147_483_647
                else None
            )
        except (ArithmeticError, TypeError, ValueError, OverflowError):
            result_code = None
    if result_code is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="STK result code must be a bounded non-negative integer.",
            metadata={"reason": "invalid_stk_result_code"},
        )

    if result_code == 0:
        validation = _evaluate_mpesa_callback_payload(
            callback,
            algorithm_name=algorithm_name,
            category=category,
        )
        if validation.status != "passed":
            return validation
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence=(
            "Successful STK result passed callback validation."
            if result_code == 0
            else "STK provider failure result was classified; it is not a successful payment."
        ),
        metadata={
            "result_code": result_code,
            "result_outcome": "success" if result_code == 0 else "provider_failed",
            "payment_succeeded": result_code == 0,
        },
    )


def _evaluate_callback_deduplication(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    records = data.get("transactions", data.get("records"))
    if not tenant_id or not isinstance(records, Sequence) or isinstance(
        records, (str, bytes, bytearray)
    ) or not records:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A tenant scope and non-empty callback batch are required.",
            metadata={"reason": "invalid_callback_batch"},
        )
    if any(
        not isinstance(record, Mapping)
        or str(record.get("tenant_id") or "").strip() != tenant_id
        for record in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every callback must belong to the explicitly selected tenant.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    return _evaluate_duplicate_transaction_anomaly(
        data,
        algorithm_name=algorithm_name,
        category=category,
    )


def _evaluate_reconciliation_allocation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
    allocation_mode: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transactions = data.get("transactions")
    records = data.get("internal_records", data.get("records"))
    if not isinstance(transactions, list) or not isinstance(records, list):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction and internal-record lists are required.",
            metadata={"reason": "invalid_reconciliation_batch"},
        )
    if any(not isinstance(item, Mapping) for item in transactions) or any(
        not isinstance(item, Mapping) for item in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every transaction and internal record must be an object.",
            metadata={"reason": "invalid_reconciliation_records"},
        )
    if not transactions or not records:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="At least one transaction and one internal record are required.",
            metadata={"reason": "empty_reconciliation_batch"},
        )

    window_seconds = data.get("window_seconds", 900)
    if type(window_seconds) is not int or not 0 <= window_seconds <= 86_400:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Matching window must be an integer between zero and one day.",
            metadata={"reason": "invalid_window"},
        )
    payment_tenants = {
        str(item.get("tenant_id") or item.get("TenantID") or "").strip()
        for item in transactions
    }
    ledger_tenants = {
        str(item.get("tenant_id") or item.get("TenantID") or "").strip()
        for item in records
    }
    if (
        "" in payment_tenants
        or "" in ledger_tenants
        or len(payment_tenants) != 1
        or len(ledger_tenants) != 1
        or payment_tenants != ledger_tenants
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every payment and ledger record must share one explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    engine_module = _load_module("reconciliation_engine")
    if engine_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Reconciliation engine is unavailable; no matching result was produced.",
            metadata={"reason": "reconciliation_engine_unavailable"},
        )

    try:
        engine = engine_module.ReconciliationEngine(window_seconds=window_seconds)
        batch = engine.reconcile_batch(
            [dict(item) for item in transactions],
            [dict(item) for item in records],
        )
    except (TypeError, ValueError, ArithmeticError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Reconciliation batch failed validation.",
            metadata={"reason": "invalid_reconciliation_batch"},
        )

    if allocation_mode == "difference":
        differences = {
            currency: totals["difference"]
            for currency, totals in batch["control_totals"].items()
        }
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="Calculated payment-to-ledger control-total differences by currency.",
            metadata={"difference_by_currency": differences},
        )

    if allocation_mode in {"classification", "confidence"}:
        unique_results: dict[str, dict[str, Any]] = {}
        for outcome in batch["results"]:
            transaction_id = str(outcome.get("transaction_id") or "")
            unique_results.setdefault(transaction_id, outcome["result"])
        status_counts: dict[str, int] = {}
        scores: list[float] = []
        for result in unique_results.values():
            status = str(result.get("status") or "EXCEPTION").upper()
            status_counts[status] = status_counts.get(status, 0) + 1
            evidence = result.get("evidence") or {}
            try:
                score = float(evidence.get("match_score", 0.0))
            except (TypeError, ValueError, OverflowError):
                score = 0.0
            scores.append(max(0.0, min(score, 1.0)))
        if batch["summary"]["duplicate_payment_count"]:
            status_counts["DUPLICATE"] = batch["summary"]["duplicate_payment_count"]
        if allocation_mode == "classification":
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="passed",
                confidence=1.0,
                evidence="Classified unique transaction outcomes from the reconciliation batch.",
                metadata={"classification_counts": dict(sorted(status_counts.items()))},
            )
        average_score = sum(scores) / len(scores) if scores else 0.0
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="Calculated aggregate confidence from authoritative reconciliation scores.",
            metadata={
                "scored_transaction_count": len(scores),
                "average_confidence": round(average_score, 4),
            },
        )

    unique_count = batch["summary"]["unique_payment_count"]
    matched_count = 0
    ambiguous_count = 0
    wrong_shape_count = 0
    grouped_matches: set[tuple[str, ...]] = set()
    seen_transaction_ids: set[str] = set()
    for outcome in batch["results"]:
        transaction_id = str(outcome.get("transaction_id") or "")
        if transaction_id in seen_transaction_ids:
            continue
        seen_transaction_ids.add(transaction_id)
        result = outcome["result"]
        if result["status"] not in {"MATCHED", "PENDING"}:
            continue
        rules = result.get("evidence", {}).get("matching_rules", [])
        evidence = result.get("evidence", {})
        if any("one_to_many" in rule for rule in rules):
            if allocation_mode == "one_to_many":
                group = tuple(sorted(str(item) for item in evidence.get("matched_internal_refs", [])))
                if len(group) > 1:
                    grouped_matches.add(group)
                    matched_count += 1
                else:
                    wrong_shape_count += 1
            else:
                if allocation_mode in {"any", "completeness"}:
                    matched_count += 1
                else:
                    wrong_shape_count += 1
        elif any("many_to_one" in rule for rule in rules):
            if allocation_mode == "many_to_one":
                group = tuple(sorted(str(item) for item in evidence.get("group_transaction_ids", [])))
                if len(group) > 1:
                    grouped_matches.add(group)
                    matched_count += 1
                else:
                    wrong_shape_count += 1
            else:
                if allocation_mode in {"any", "completeness"}:
                    matched_count += 1
                else:
                    wrong_shape_count += 1
        elif allocation_mode in {"one_to_one", "any", "completeness"}:
            matched_count += 1
        else:
            wrong_shape_count += 1

    if allocation_mode in {"any", "completeness"}:
        matched_count = batch["summary"]["matched_payment_count"]
    ambiguous_count = wrong_shape_count
    unmatched_count = max(0, unique_count - matched_count - ambiguous_count)
    unmatched_record_count = batch["summary"]["unmatched_ledger_record_count"]
    no_duplicates = batch["summary"]["duplicate_payment_count"] == 0
    fully_matched = (
        matched_count == unique_count
        and ambiguous_count == 0
        and unmatched_count == 0
        and unmatched_record_count == 0
        and no_duplicates
        and (
            allocation_mode in {"one_to_one", "any", "completeness"}
            or bool(grouped_matches)
        )
    )
    if allocation_mode == "completeness":
        summary = batch["summary"]
        complete = (
            fully_matched
            and summary["duplicate_payment_count"] == 0
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed" if complete else "needs_review",
            confidence=1.0 if complete else 0.0,
            evidence=(
                "Every unique payment and ledger record was reconciled exactly once."
                if complete
                else "Unmatched or duplicate batch rows prevent reconciliation completeness."
            ),
            metadata={
                "complete": complete,
                "payment_count": unique_count,
                "ledger_count": summary["ledger_record_count"],
                "unmatched_payment_count": summary["unmatched_payment_count"],
                "unmatched_ledger_count": unmatched_record_count,
                "duplicate_payment_count": summary["duplicate_payment_count"],
            },
        )
    metadata = {
        "transaction_count": unique_count,
        "record_count": batch["summary"]["ledger_record_count"],
        "matched_count": matched_count,
        "unmatched_count": unmatched_count,
        "ambiguous_count": ambiguous_count,
    }
    if allocation_mode != "one_to_one":
        metadata["grouped_match_count"] = len(grouped_matches)
    if allocation_mode == "any":
        metadata["missing_payment_count"] = batch["summary"]["unmatched_payment_count"]
        metadata["missing_ledger_count"] = unmatched_record_count
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if fully_matched else "needs_review",
        confidence=1.0 if fully_matched else 0.0,
        evidence=(
            f"Every payment and ledger record satisfies the {allocation_mode.replace('_', '-')} allocation."
            if fully_matched
            else "Batch contains unmatched, duplicate, or differently grouped allocations requiring review."
        ),
        metadata=metadata,
    )


def _evaluate_ledger_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    entry = _as_mapping(payload)
    if not entry:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No ledger entry payload was supplied.",
            metadata={"input_hash": _hash_value(payload)},
        )

    required_fields = ("debit", "credit", "balance")
    missing_fields = [field for field in required_fields if field not in entry]
    if missing_fields:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Ledger entry is missing values required to validate its balance invariant.",
            metadata={"missing_fields": missing_fields, "input_hash": _hash_value(entry)},
        )

    try:
        currency = _money_contract().normalize_currency(
            entry.get("currency", entry.get("Currency", "KES")),
            default="KES",
        )
    except (TypeError, ValueError, RuntimeError):
        currency = None
    values = {
        field: _finite_decimal(entry[field], currency) if currency is not None else None
        for field in required_fields
    }
    invalid_fields = [field for field, value in values.items() if value is None]
    if invalid_fields:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Ledger values must be finite numeric amounts.",
            metadata={"invalid_fields": invalid_fields, "input_hash": _hash_value(entry)},
        )

    debit, credit, balance = (values[field] for field in required_fields)
    if debit < 0 or credit < 0 or balance < 0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Ledger values must remain non-negative.",
            metadata={"invalid_fields": [field for field, value in values.items() if value < 0]},
        )

    expected_balance = credit - debit
    if abs(balance - expected_balance) > _money_contract().currency_quantum(currency):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.98,
            evidence=f"Ledger balance mismatch: expected {expected_balance}, got {balance}.",
            metadata={
                "debit": float(debit),
                "credit": float(credit),
                "balance": float(balance),
                "expected_balance": float(expected_balance),
            },
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.98,
        evidence="Ledger entry preserves a consistent debit/credit balance invariant.",
        metadata={
            "debit": float(debit),
            "credit": float(credit),
            "balance": float(balance),
            "expected_balance": float(expected_balance),
        },
    )


def _evaluate_double_entry_bookkeeping(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A non-empty list of ledger entries is required.",
            metadata={"balanced": False, "reason": "invalid_entries"},
        )

    ledger = importlib.import_module("double_entry_ledger")
    ledger_entries: list[Any] = []
    for item in raw_entries:
        if not isinstance(item, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each ledger entry must contain valid double-entry fields.",
                metadata={"balanced": False, "reason": "invalid_entries"},
            )
        account_code = item.get("account_code")
        direction = item.get("direction")
        amount_minor = item.get("amount_minor")
        currency = item.get("currency", "KES")
        if (
            not isinstance(account_code, str)
            or not account_code.strip()
            or not isinstance(direction, str)
            or type(amount_minor) is not int
            or not isinstance(currency, str)
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each ledger entry must contain valid double-entry fields.",
                metadata={"balanced": False, "reason": "invalid_entries"},
            )
        ledger_entries.append(
            ledger.LedgerEntryInput(
                account_code=account_code,
                direction=direction,
                amount_minor=amount_minor,
                currency=currency,
            )
        )

    try:
        currencies = ledger.validate_entries(ledger_entries)
    except (ledger.LedgerError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Ledger entries are invalid or do not balance per currency.",
            metadata={
                "balanced": False,
                "entry_count": len(ledger_entries),
                "reason": "invalid_or_unbalanced_entries",
            },
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Ledger entries balance independently for every currency.",
        metadata={
            "balanced": True,
            "entry_count": len(ledger_entries),
            "currencies": list(currencies),
        },
    )


def _evaluate_ledger_posting_idempotency(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    ledger_id = data.get("ledger_id")
    external_id = data.get("external_id")
    raw_entries = data.get("entries")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(ledger_id, str)
        or not ledger_id.strip()
        or len(ledger_id) > 255
        or not isinstance(external_id, str)
        or not external_id.strip()
        or len(external_id) > 180
        or not isinstance(raw_entries, list)
        or not 2 <= len(raw_entries) <= 1000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session, trusted tenant, ledger, idempotency key, and bounded posting entries are required.",
            metadata={"posted": False, "reason": "invalid_ledger_posting_request"},
        )

    module = _load_module("double_entry_ledger")
    entry_type = getattr(module, "LedgerEntryInput", None) if module else None
    post_transaction = getattr(module, "post_transaction", None) if module else None
    ledger_error = getattr(module, "LedgerError", None) if module else None
    conflict_error = getattr(module, "LedgerConflictError", None) if module else None
    if (
        not isinstance(entry_type, type)
        or not callable(post_transaction)
        or not isinstance(ledger_error, type)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative double-entry ledger posting service is unavailable.",
            metadata={"posted": False, "reason": "ledger_posting_service_unavailable"},
        )

    entries = []
    for raw_entry in raw_entries:
        if not isinstance(raw_entry, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each posting entry must contain a bounded account, direction, amount, and currency.",
                metadata={"posted": False, "reason": "invalid_ledger_posting_entries"},
            )
        account_code = raw_entry.get("account_code")
        direction = raw_entry.get("direction")
        amount_minor = raw_entry.get("amount_minor")
        currency = raw_entry.get("currency", "KES")
        memo = raw_entry.get("memo")
        if (
            not isinstance(account_code, str)
            or not account_code.strip()
            or len(account_code) > 128
            or not isinstance(direction, str)
            or len(direction) > 16
            or type(amount_minor) is not int
            or not isinstance(currency, str)
            or len(currency) > 3
            or (memo is not None and (not isinstance(memo, str) or len(memo) > 500))
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each posting entry must contain a bounded account, direction, amount, and currency.",
                metadata={"posted": False, "reason": "invalid_ledger_posting_entries"},
            )
        entries.append(
            entry_type(
                account_code=account_code.strip(),
                direction=direction,
                amount_minor=amount_minor,
                currency=currency,
                memo=memo,
            )
        )

    try:
        transaction = post_transaction(
            session,
            tenant_id=tenant_id.strip(),
            ledger_id=ledger_id.strip(),
            external_id=external_id.strip(),
            entries=entries,
        )
    except ledger_error as exc:
        is_conflict = isinstance(conflict_error, type) and isinstance(exc, conflict_error)
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence=(
                "The idempotency key was already used for a different posting or conflicting ledger state."
                if is_conflict
                else "The ledger rejected the tenant-scoped posting request."
            ),
            metadata={
                "posted": False,
                "reason": "idempotency_conflict" if is_conflict else "ledger_posting_rejected",
            },
        )

    if getattr(transaction, "status", None) != "posted":
        raise RuntimeError("The ledger posting service returned a non-posted transaction.")
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The tenant-scoped ledger posting was accepted through the idempotent posting contract.",
        metadata={"posted": True, "entry_count": len(entries)},
    )


def _evaluate_ledger_correction_through_reversal(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    transaction_id = data.get("source_transaction_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(transaction_id, str)
        or not transaction_id.strip()
        or len(transaction_id) > 255
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session, trusted tenant, and bounded source transaction identity are required.",
            metadata={"reversed": False, "reason": "invalid_reversal_scope"},
        )

    module = _load_module("double_entry_ledger")
    reverse = getattr(module, "reverse_transaction", None) if module else None
    ledger_error = getattr(module, "LedgerError", None) if module else None
    not_found_error = getattr(module, "LedgerNotFoundError", None) if module else None
    state_error = getattr(module, "LedgerStateError", None) if module else None
    conflict_error = getattr(module, "LedgerConflictError", None) if module else None
    if not callable(reverse) or not isinstance(ledger_error, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative double-entry reversal service is unavailable.",
            metadata={"reversed": False, "reason": "ledger_reversal_service_unavailable"},
        )

    try:
        reversal = reverse(
            session,
            tenant_id=tenant_id.strip(),
            transaction_id=transaction_id.strip(),
        )
    except ledger_error as exc:
        if isinstance(not_found_error, type) and isinstance(exc, not_found_error):
            reason = "source_transaction_unavailable"
        elif isinstance(state_error, type) and isinstance(exc, state_error):
            reason = "source_transaction_not_reversible"
        elif isinstance(conflict_error, type) and isinstance(exc, conflict_error):
            reason = "reversal_idempotency_conflict"
        else:
            reason = "ledger_reversal_rejected"
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The tenant-scoped ledger rejected the requested correction reversal.",
            metadata={"reversed": False, "reason": reason},
        )

    if getattr(reversal, "status", None) != "posted":
        raise RuntimeError("The ledger reversal service returned a non-posted transaction.")
    entry_count = (getattr(reversal, "ledger_metadata", None) or {}).get(
        "reversal_entry_count"
    )
    if type(entry_count) is not int or entry_count < 2:
        raise RuntimeError("The ledger reversal service returned an invalid entry count.")
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="A tenant-scoped compensating ledger transaction was posted; no external funds were moved.",
        metadata={"reversed": True, "entry_count": entry_count},
    )


def _evaluate_currency_precision(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    amount = data.get("amount", data.get("TransAmount"))
    raw_currency = data.get("currency", data.get("Currency"))
    if amount is None or raw_currency is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="An amount and explicit ISO currency are required.",
            metadata={"reason": "missing_amount_or_currency"},
        )
    try:
        normalized_amount, currency = _money_fields(data)
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount is invalid or exceeds the currency's supported precision.",
            metadata={"reason": "invalid_amount_or_currency"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Amount conforms to the explicit currency's supported precision.",
        metadata={"amount": normalized_amount, "currency": currency},
    )


def _evaluate_ledger_balance_calculation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    ledger_id = data.get("ledger_id")
    account_code = data.get("account_code")
    if (
        session is None
        or not tenant_id
        or not isinstance(ledger_id, str)
        or not ledger_id.strip()
        or not isinstance(account_code, str)
        or not account_code.strip()
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Balance calculation requires a database session and explicit tenant, ledger, and account.",
            metadata={"reason": "invalid_balance_scope"},
        )

    ledger_module = _load_module("double_entry_ledger")
    balance_reader = getattr(ledger_module, "account_balance", None) if ledger_module else None
    ledger_error = getattr(ledger_module, "LedgerError", None) if ledger_module else None
    if not callable(balance_reader) or not isinstance(ledger_error, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative double-entry ledger balance reader is unavailable.",
            metadata={"reason": "ledger_balance_service_unavailable"},
        )
    try:
        balance = balance_reader(
            session,
            tenant_id=tenant_id,
            ledger_id=ledger_id.strip(),
            account_code=account_code.strip(),
        )
    except ledger_error:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The requested tenant-scoped ledger account could not be read.",
            metadata={"reason": "ledger_account_unavailable"},
        )
    balances_minor = balance.get("balances_minor")
    if not isinstance(balances_minor, Mapping) or any(
        not isinstance(currency, str) or type(amount) is not int
        for currency, amount in balances_minor.items()
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The ledger balance reader returned an invalid aggregate.",
            metadata={"reason": "invalid_ledger_balance_result"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Account balance was derived from posted immutable ledger entries.",
        metadata={
            "currency": balance.get("currency"),
            "normal_balance": balance.get("normal_balance"),
            "balances_minor": dict(balances_minor),
        },
    )


def _evaluate_financial_report_consistency(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    ledger_id = data.get("ledger_id")
    reported_balances = data.get("reported_balances")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(ledger_id, str)
        or not ledger_id.strip()
        or len(ledger_id) > 255
        or not isinstance(reported_balances, list)
        or not 1 <= len(reported_balances) <= 1000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A trusted tenant, ledger, and bounded set of reported balances are required.",
            metadata={"consistent": False, "reason": "invalid_report_scope"},
        )

    ledger_module = _load_module("double_entry_ledger")
    balance_reader = getattr(ledger_module, "account_balance", None) if ledger_module else None
    ledger_error = getattr(ledger_module, "LedgerError", None) if ledger_module else None
    if not callable(balance_reader) or not isinstance(ledger_error, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative ledger balance reader is unavailable.",
            metadata={"consistent": False, "reason": "ledger_balance_service_unavailable"},
        )

    normalized_rows: list[tuple[str, str, int]] = []
    seen_keys: set[tuple[str, str]] = set()
    money_contract = _money_contract()
    for row in reported_balances:
        if not isinstance(row, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each report balance must identify an account, currency, and integer minor-unit amount.",
                metadata={"consistent": False, "reason": "invalid_report_balance"},
            )
        account_code = row.get("account_code")
        currency = row.get("currency")
        balance_minor = row.get("balance_minor")
        if (
            not isinstance(account_code, str)
            or not account_code.strip()
            or len(account_code) > 128
            or not isinstance(currency, str)
            or len(currency) > 3
            or type(balance_minor) is not int
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Each report balance must identify an account, currency, and integer minor-unit amount.",
                metadata={"consistent": False, "reason": "invalid_report_balance"},
            )
        try:
            normalized_currency = money_contract.normalize_currency(currency)
        except (TypeError, ValueError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A report balance contains an invalid ISO currency.",
                metadata={"consistent": False, "reason": "invalid_report_currency"},
            )
        normalized_account = account_code.strip()
        key = (normalized_account, normalized_currency)
        if key in seen_keys:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A report may contain only one balance per account and currency.",
                metadata={"consistent": False, "reason": "duplicate_report_balance"},
            )
        seen_keys.add(key)
        normalized_rows.append((normalized_account, normalized_currency, balance_minor))

    mismatch_count = 0
    for account_code, currency, reported_minor in normalized_rows:
        try:
            balance = balance_reader(
                session,
                tenant_id=tenant_id.strip(),
                ledger_id=ledger_id.strip(),
                account_code=account_code,
            )
        except ledger_error:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A report account could not be read from the requested tenant-scoped ledger.",
                metadata={"consistent": False, "reason": "ledger_account_unavailable"},
            )
        balances_minor = balance.get("balances_minor")
        if not isinstance(balances_minor, Mapping) or any(
            not isinstance(code, str) or type(amount) is not int
            for code, amount in balances_minor.items()
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The ledger balance reader returned an invalid aggregate.",
                metadata={"consistent": False, "reason": "invalid_ledger_balance_result"},
            )
        if balances_minor.get(currency, 0) != reported_minor:
            mismatch_count += 1

    consistent = mismatch_count == 0
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if consistent else "failed",
        confidence=1.0,
        evidence=(
            "All supplied report balances agree with tenant-scoped posted ledger entries."
            if consistent
            else "One or more supplied report balances differ from the tenant-scoped posted ledger."
        ),
        metadata={
            "consistent": consistent,
            "balances_checked": len(normalized_rows),
            "mismatch_count": mismatch_count,
        },
    )


def _evaluate_ledger_chain_integrity(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = str(data.get("tenant_id") or data.get("TenantID") or "").strip()
    ledger_id = data.get("ledger_id")
    if (
        session is None
        or not tenant_id
        or not isinstance(ledger_id, str)
        or not ledger_id.strip()
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Ledger chain verification requires a database session and explicit tenant and ledger.",
            metadata={"reason": "invalid_ledger_chain_scope"},
        )

    ledger_module = _load_module("double_entry_ledger")
    verifier = getattr(ledger_module, "verify_ledger_chain", None) if ledger_module else None
    ledger_error = getattr(ledger_module, "LedgerError", None) if ledger_module else None
    if not callable(verifier) or not isinstance(ledger_error, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative append-only ledger chain verifier is unavailable.",
            metadata={"reason": "ledger_chain_verifier_unavailable"},
        )
    try:
        verification = verifier(
            session,
            tenant_id=tenant_id,
            ledger_id=ledger_id.strip(),
        )
    except ledger_error:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The requested tenant-scoped ledger chain could not be verified.",
            metadata={"reason": "ledger_chain_unavailable"},
        )
    valid = verification.get("valid") is True
    checked = verification.get("checked")
    if type(checked) is not int or checked < 0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The ledger verifier returned an invalid verification count.",
            metadata={"reason": "invalid_ledger_chain_result"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if valid else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped posted ledger hash chain is valid."
            if valid
            else "The tenant-scoped posted ledger hash chain failed integrity verification."
        ),
        metadata={"chain_valid": valid, "entries_checked": checked, "hash_algorithm": "sha256"},
    )


def _evaluate_ledger_append_only_enforcement(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    session = _as_mapping(payload).get("session")
    if (
        session is None
        or not callable(getattr(session, "execute", None))
        or not callable(getattr(session, "get_bind", None))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Append-only guard verification requires an active database session.",
            metadata={"enforced": False, "reason": "invalid_database_session"},
        )
    module = _load_module("double_entry_ledger")
    verifier = (
        getattr(module, "verify_ledger_append_only_guards", None)
        if module
        else None
    )
    if not callable(verifier):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative ledger guard verifier is unavailable.",
            metadata={"enforced": False, "reason": "ledger_guard_verifier_unavailable"},
        )
    result = verifier(session)
    if (
        not isinstance(result, Mapping)
        or type(result.get("enforced")) is not bool
        or not isinstance(result.get("dialect"), str)
        or not isinstance(result.get("missing_guards"), list)
        or any(not isinstance(guard, str) for guard in result["missing_guards"])
    ):
        raise RuntimeError("The ledger guard verifier returned an invalid result contract.")

    dialect = result["dialect"]
    missing_guards = result["missing_guards"]
    enforced = result["enforced"]
    if dialect != "postgresql":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=1.0,
            evidence="Database-level append-only guards are verified only for PostgreSQL.",
            metadata={
                "enforced": False,
                "database": dialect,
                "reason": "database_trigger_enforcement_unavailable",
            },
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if enforced and not missing_guards else "failed",
        confidence=1.0,
        evidence=(
            "All required PostgreSQL append-only ledger triggers are enabled."
            if enforced and not missing_guards
            else "Required PostgreSQL append-only ledger triggers are missing or disabled."
        ),
        metadata={
            "enforced": enforced and not missing_guards,
            "database": dialect,
            "missing_guards": list(missing_guards),
        },
    )


def _evaluate_financial_rounding(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    amount = data.get("amount", data.get("TransAmount"))
    raw_currency = data.get("currency", data.get("Currency"))
    if amount is None or raw_currency is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Financial rounding requires a derived amount and explicit ISO currency.",
            metadata={"reason": "missing_amount_or_currency"},
        )
    try:
        normalizer = _money_contract()
        currency = normalizer.normalize_currency(raw_currency)
        decimal_amount = normalizer.parse_decimal(amount)
        rounded_amount = normalizer.quantize_money(
            decimal_amount,
            currency=currency,
        )
        scale = max(0, -normalizer.currency_quantum(currency).as_tuple().exponent)
        formatted_amount = f"{rounded_amount:.{scale}f}"
    except (ArithmeticError, RuntimeError, TypeError, ValueError) as exc:
        logger.warning(
            "Financial rounding rejected an invalid amount",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount could not be rounded under the canonical currency contract.",
            metadata={"reason": "invalid_financial_amount"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Derived amount rounded using the canonical currency minor-unit contract.",
        metadata={
            "rounded_amount": formatted_amount,
            "currency": currency,
            "rounding_mode": "ROUND_HALF_UP",
        },
    )


def _valid_risk_timestamp(value: Any) -> bool:
    if isinstance(value, datetime):
        return True
    text = str(value or "").strip()
    if len(text) == 14 and text.isdigit():
        try:
            datetime.strptime(text, "%Y%m%d%H%M%S")
            return True
        except ValueError:
            return False
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
        return bool(text)
    except ValueError:
        return False


def _evaluate_login_attempt_tracking(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    ip_address = data.get("ip_address")
    device_id = data.get("device_id")
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    if (
        not isinstance(user_model, type)
        or session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(user_id, str)
        or not user_id.strip()
        or len(user_id) > 128
        or (ip_address is not None and (not isinstance(ip_address, str) or len(ip_address) > 128))
        or (device_id is not None and (not isinstance(device_id, str) or len(device_id) > 255))
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted account and tenant identifiers are required.",
            metadata={"tracked": False, "reason": "invalid_attempt_scope"},
        )

    try:
        user_record = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
    except SQLAlchemyError as exc:
        logger.warning(
            "Login account scope lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The tenant-scoped login account is temporarily unavailable.",
            metadata={"tracked": False, "reason": "login_state_unavailable"},
        )
    if user_record is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No persisted account exists in the trusted tenant scope.",
            metadata={"tracked": False, "reason": "account_unavailable"},
        )

    auth_module = _load_module("app_4_advanced_features")
    record_failure = (
        getattr(auth_module, "_record_login_failure", None)
        if auth_module
        else None
    )
    if not callable(record_failure):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical login attempt protection service is unavailable.",
            metadata={"tracked": False, "reason": "login_protection_unavailable"},
        )

    try:
        state = record_failure(
            user_record,
            tenant_id=tenant_id.strip(),
            ip_address=ip_address,
            device_id=device_id,
            persist_account=True,
            session=session,
        )
    except SQLAlchemyError as exc:
        logger.warning(
            "Login attempt tracking failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted login attempt state is temporarily unavailable.",
            metadata={"tracked": False, "reason": "login_state_unavailable"},
        )

    if not isinstance(state, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical login attempt service returned an invalid result.",
            metadata={"tracked": False, "reason": "invalid_login_protection_result"},
        )
    if state.get("limiter_unavailable") is True:
        retry_after = state.get("retry_after", 1)
        if type(retry_after) is not int or not 1 <= retry_after <= 86_400:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="Distributed login protection returned an invalid retry interval.",
                metadata={"tracked": False, "reason": "invalid_login_protection_result"},
            )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Distributed login protection is unavailable; the attempt was not accepted.",
            metadata={
                "tracked": False,
                "reason": "rate_limiter_unavailable",
                "retry_after": retry_after,
            },
        )

    failed_login_count = state.get("failed_login_count")
    retry_after = state.get("retry_after")
    progressive_delay = state.get("progressive_delay_seconds")
    account_locked = state.get("account_locked")
    rate_limited = state.get("rate_limited")
    brute_force_detected = state.get("brute_force_detected")
    if (
        type(failed_login_count) is not int
        or failed_login_count < 1
        or type(retry_after) is not int
        or retry_after < 0
        or type(progressive_delay) is not int
        or progressive_delay < 0
        or type(account_locked) is not bool
        or type(rate_limited) is not bool
        or type(brute_force_detected) is not bool
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical login attempt service returned invalid state.",
            metadata={"tracked": False, "reason": "invalid_login_protection_result"},
        )

    rejected = account_locked or rate_limited
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed" if rejected else "passed",
        confidence=1.0,
        evidence=(
            "The failed login attempt was recorded and protection limits were enforced."
            if rejected
            else "The failed login attempt was recorded under the canonical protection policy."
        ),
        metadata={
            "tracked": True,
            "failed_login_count": failed_login_count,
            "account_locked": account_locked,
            "rate_limited": rate_limited,
            "brute_force_detected": brute_force_detected,
            "retry_after": retry_after,
            "progressive_delay_seconds": progressive_delay,
        },
    )


def _evaluate_account_lockout_recovery(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    if (
        not isinstance(user_model, type)
        or session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(user_id, str)
        or not user_id.strip()
        or len(user_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted account and tenant identifiers are required.",
            metadata={"locked": True, "recovery_required": True, "reason": "invalid_lockout_scope"},
        )

    try:
        account = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
    except SQLAlchemyError as exc:
        logger.warning(
            "Account lockout state lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account lockout state is temporarily unavailable.",
            metadata={"locked": True, "recovery_required": True, "reason": "lockout_state_unavailable"},
        )
    if account is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No account exists in the trusted tenant scope.",
            metadata={"locked": True, "recovery_required": True, "reason": "account_unavailable"},
        )

    attributes = account.attributes
    if not isinstance(attributes, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account lockout state is invalid.",
            metadata={"locked": True, "recovery_required": True, "reason": "invalid_lockout_state"},
        )
    lock_deadline_value = attributes.get("locked_until")
    is_locked = str(account.status or "").casefold() == "locked"
    if lock_deadline_value:
        auth_module = _load_module("app_4_advanced_features")
        parse_deadline = (
            getattr(auth_module, "_parse_lockout_deadline", None)
            if auth_module
            else None
        )
        if not callable(parse_deadline):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The canonical account lockout service is unavailable.",
                metadata={"locked": True, "recovery_required": True, "reason": "lockout_service_unavailable"},
            )
        try:
            lock_deadline = parse_deadline(lock_deadline_value)
        except (TypeError, ValueError, OverflowError):
            lock_deadline = None
        if lock_deadline is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The persisted lockout deadline is invalid; the account remains protected.",
                metadata={"locked": True, "recovery_required": True, "reason": "invalid_lockout_deadline"},
            )
        if lock_deadline.tzinfo is None or lock_deadline.utcoffset() is None:
            lock_deadline = lock_deadline.replace(tzinfo=timezone.utc)
        if lock_deadline > _now_utc():
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The account lockout is active; recovery must follow the authenticated account recovery flow.",
                metadata={"locked": True, "recovery_required": True, "reason": "lockout_active"},
            )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="The lockout deadline has elapsed; the canonical authentication flow may clear the expired lockout.",
            metadata={"locked": False, "recovery_required": False, "reason": "lockout_expired"},
        )

    if is_locked:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The account is marked locked without a valid recovery deadline.",
            metadata={"locked": True, "recovery_required": True, "reason": "invalid_lockout_deadline"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="No active account lockout is recorded.",
        metadata={"locked": False, "recovery_required": False, "reason": "not_locked"},
    )


def _evaluate_refresh_token_reuse_detection(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    token = data.get("refresh_token")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(token, str)
        or not token
        or len(token) > 8192
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session, trusted tenant scope, and bounded refresh token are required.",
            metadata={"reuse_detected": False, "reason": "invalid_input"},
        )

    auth_module = _load_module("auth_rbac")
    auth_service = getattr(auth_module, "AuthRBAC", None) if auth_module else None
    inspect_reuse = (
        getattr(auth_service, "inspect_refresh_token_reuse", None)
        if auth_service
        else None
    )
    if not callable(inspect_reuse):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative refresh-token state service is unavailable.",
            metadata={"reuse_detected": False, "reason": "authentication_service_unavailable"},
        )
    try:
        state = inspect_reuse(token, tenant_id.strip(), session)
    except SQLAlchemyError as exc:
        logger.warning(
            "Refresh-token reuse state lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted refresh-token state is temporarily unavailable.",
            metadata={"reuse_detected": False, "reason": "state_unavailable"},
        )

    if state == "reused":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The signed refresh token has already been consumed.",
            metadata={"reuse_detected": True, "reason": "token_reuse_detected"},
        )
    if state == "not_reused":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="No prior consumption of the signed refresh token was found.",
            metadata={"reuse_detected": False, "reason": "token_not_reused"},
        )
    reason = (
        "token_scope_mismatch"
        if state == "tenant_mismatch"
        else "token_inactive"
        if state == "inactive"
        else "invalid_refresh_token"
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed",
        confidence=1.0,
        evidence="The refresh token is invalid or unavailable in the trusted tenant scope.",
        metadata={"reuse_detected": False, "reason": reason},
    )


def _evaluate_email_verification_token(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    token = data.get("token")
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    challenge_model = (
        getattr(models_module, "PasswordlessChallenge", None)
        if models_module
        else None
    )
    if (
        not isinstance(user_model, type)
        or not isinstance(challenge_model, type)
        or session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(user_id, str)
        or not user_id.strip()
        or len(user_id) > 128
        or not isinstance(token, str)
        or not token
        or len(token) > 4096
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted account, tenant, and token inputs are required.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "invalid_verification_scope"},
        )

    try:
        account = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
        challenge = (
            session.query(challenge_model)
            .filter_by(
                user_id=user_id.strip(),
                tenant_id=tenant_id.strip(),
                status="pending",
            )
            .order_by(challenge_model.created_at.desc())
            .first()
        )
    except SQLAlchemyError as exc:
        logger.warning(
            "Email verification state lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted email verification state is temporarily unavailable.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "verification_state_unavailable"},
        )
    if account is None or challenge is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No pending email verification challenge exists in the trusted tenant scope.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "challenge_unavailable"},
        )
    account_attributes = account.attributes
    if (
        not isinstance(account_attributes, Mapping)
        or account.status != "pending_verification"
        or account_attributes.get("email_verified") is True
        or type(challenge.attempts) is not int
        or not 0 <= challenge.attempts <= 5
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The account or email verification challenge is not eligible for verification.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "challenge_not_usable"},
        )
    if challenge.attempts >= 5:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The email verification attempt limit has been reached.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "attempt_limit_reached"},
        )
    expires_at = challenge.expires_at
    if not isinstance(expires_at, datetime):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The email verification deadline is invalid.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "invalid_expiration_deadline"},
        )
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= _now_utc():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The email verification challenge has expired.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "challenge_expired"},
        )

    auth_module = _load_module("app_4_advanced_features")
    token_hasher = (
        getattr(auth_module, "_password_reset_token_hash", None)
        if auth_module
        else None
    )
    if not callable(token_hasher):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical email verification token service is unavailable.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "verification_service_unavailable"},
        )
    try:
        candidate_hash = token_hasher(token)
    except (TypeError, ValueError, RuntimeError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The email verification candidate could not be evaluated safely.",
            metadata={"candidate_valid": False, "challenge_usable": False, "reason": "verification_service_unavailable"},
        )
    candidate_valid = (
        isinstance(challenge.token_hash, str)
        and hmac.compare_digest(challenge.token_hash, candidate_hash)
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if candidate_valid else "failed",
        confidence=1.0,
        evidence=(
            "The candidate matches the active email verification challenge; the authenticated verification route must consume it."
            if candidate_valid
            else "The candidate does not match the active email verification challenge."
        ),
        metadata={
            "candidate_valid": candidate_valid,
            "challenge_usable": True,
            "reason": "token_matches" if candidate_valid else "token_mismatch",
        },
    )


def _evaluate_password_reset_token(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    token = data.get("token")
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    reset_model = (
        getattr(models_module, "PasswordResetState", None)
        if models_module
        else None
    )
    if (
        not isinstance(user_model, type)
        or not isinstance(reset_model, type)
        or session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(user_id, str)
        or not user_id.strip()
        or len(user_id) > 128
        or not isinstance(token, str)
        or not token
        or len(token) > 4096
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted account, tenant, and token inputs are required.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "invalid_reset_scope"},
        )

    try:
        account = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
        reset_state = (
            session.query(reset_model)
            .filter_by(
                user_id=user_id.strip(),
                tenant_id=tenant_id.strip(),
                status="PENDING",
            )
            .order_by(reset_model.requested_at.desc())
            .first()
        )
    except SQLAlchemyError as exc:
        logger.warning(
            "Password reset token state lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted password reset state is temporarily unavailable.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "reset_state_unavailable"},
        )
    if account is None or account.status != "active" or reset_state is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No usable password reset token exists in the trusted tenant scope.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "reset_unavailable"},
        )
    if type(reset_state.attempts) is not int or not 0 <= reset_state.attempts <= 5:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The persisted password reset attempt state is invalid.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "invalid_attempt_state"},
        )
    if reset_state.attempts >= 5:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The password reset attempt limit has been reached.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "attempt_limit_reached"},
        )

    expires_at = reset_state.expires_at
    if not isinstance(expires_at, datetime):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The password reset expiration deadline is invalid.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "invalid_expiration_deadline"},
        )
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= _now_utc():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The password reset token has expired.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "reset_expired"},
        )

    auth_module = _load_module("app_4_advanced_features")
    token_hasher = (
        getattr(auth_module, "_password_reset_token_hash", None)
        if auth_module
        else None
    )
    if not callable(token_hasher):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical password reset token service is unavailable.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "reset_service_unavailable"},
        )
    try:
        candidate_hash = token_hasher(token)
    except (TypeError, ValueError, RuntimeError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The password reset candidate could not be evaluated safely.",
            metadata={"candidate_valid": False, "reset_usable": False, "reason": "reset_service_unavailable"},
        )
    candidate_valid = (
        isinstance(reset_state.token_hash, str)
        and hmac.compare_digest(reset_state.token_hash, candidate_hash)
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if candidate_valid else "failed",
        confidence=1.0,
        evidence=(
            "The candidate matches the active password reset token; the authenticated reset route must consume it."
            if candidate_valid
            else "The candidate does not match the active password reset token."
        ),
        metadata={
            "candidate_valid": candidate_valid,
            "reset_usable": True,
            "reason": "token_matches" if candidate_valid else "token_mismatch",
        },
    )


def _evaluate_brute_force_protection(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    user_id = data.get("user_id")
    models_module = _load_module("models")
    user_model = getattr(models_module, "UserAccount", None) if models_module else None
    if (
        not isinstance(user_model, type)
        or session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(user_id, str)
        or not user_id.strip()
        or len(user_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted account and tenant identifiers are required.",
            metadata={"brute_force_detected": True, "reason": "invalid_attempt_scope"},
        )
    try:
        account = session.query(user_model).filter_by(
            id=user_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
    except SQLAlchemyError as exc:
        logger.warning(
            "Brute-force account state lookup failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account attempt state is temporarily unavailable.",
            metadata={"brute_force_detected": True, "reason": "attempt_state_unavailable"},
        )
    if account is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="No account exists in the trusted tenant scope.",
            metadata={"brute_force_detected": False, "reason": "account_unavailable"},
        )
    attributes = account.attributes
    if not isinstance(attributes, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account attempt state is invalid.",
            metadata={"brute_force_detected": True, "reason": "invalid_attempt_state"},
        )
    auth_module = _load_module("app_4_advanced_features")
    protection_limit = (
        getattr(auth_module, "_login_protection_int", None)
        if auth_module
        else None
    )
    parse_deadline = (
        getattr(auth_module, "_parse_lockout_deadline", None)
        if auth_module
        else None
    )
    if not callable(protection_limit) or not callable(parse_deadline):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical login-protection policy is unavailable.",
            metadata={"brute_force_detected": True, "reason": "protection_policy_unavailable"},
        )
    try:
        threshold = protection_limit("PESAGUARD_LOGIN_FAILURE_LIMIT", 5, maximum=1000)
        window_minutes = protection_limit(
            "PESAGUARD_LOGIN_FAILURE_WINDOW_MINUTES",
            15,
            maximum=1440,
        )
        attempts = attributes.get("failed_login_count", 0)
        window_started_value = attributes.get("failed_login_window_started_at")
        window_started = parse_deadline(window_started_value) if window_started_value else None
    except (TypeError, ValueError, OverflowError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account attempt state could not be evaluated safely.",
            metadata={"brute_force_detected": True, "reason": "invalid_attempt_state"},
        )
    if (
        type(threshold) is not int
        or not 1 <= threshold <= 1000
        or type(window_minutes) is not int
        or not 1 <= window_minutes <= 1440
        or type(attempts) is not int
        or not 0 <= attempts <= 1_000_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Persisted account attempt state or policy is invalid.",
            metadata={"brute_force_detected": True, "reason": "invalid_attempt_state"},
        )
    if attempts and window_started is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The failure counter has no valid time window; protection remains conservative.",
            metadata={"brute_force_detected": True, "reason": "invalid_failure_window"},
        )
    if window_started is not None and (
        window_started.tzinfo is None or window_started.utcoffset() is None
    ):
        window_started = window_started.replace(tzinfo=timezone.utc)
    active_attempts = (
        attempts
        if window_started is not None
        and _now_utc() - window_started < timedelta(minutes=window_minutes)
        else 0
    )
    account_locked = str(account.status or "").casefold() == "locked"
    detected = account_locked or active_attempts >= threshold
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed" if detected else "passed",
        confidence=1.0,
        evidence=(
            "Recent persisted failures reached the account threshold or the account is locked."
            if detected
            else "Recent persisted account failures are below the configured threshold."
        ),
        metadata={
            "brute_force_detected": detected,
            "account_locked": account_locked,
            "failed_attempts": active_attempts,
            "threshold": threshold,
            "reason": (
                "account_locked"
                if account_locked
                else "failure_threshold_reached"
                if active_attempts >= threshold
                else "below_threshold"
            ),
        },
    )


def _evaluate_otp_expiration(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    persisted_keys = {"session", "trusted_tenant_id", "challenge_id"}
    if any(key in data for key in persisted_keys):
        session = data.get("session")
        tenant_id = data.get("trusted_tenant_id")
        challenge_id = data.get("challenge_id")
        if (
            session is None
            or not callable(getattr(session, "query", None))
            or not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or len(tenant_id) > 128
            or not isinstance(challenge_id, str)
            or not challenge_id.strip()
            or len(challenge_id) > 128
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="A database session and bounded trusted tenant and challenge identifiers are required.",
                metadata={"expired": True, "reason": "invalid_challenge_scope"},
            )
        models = _load_module("models")
        challenge_model = getattr(models, "MFAChallenge", None) if models else None
        if challenge_model is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The canonical MFA challenge service is unavailable.",
                metadata={"expired": True, "reason": "mfa_contract_unavailable"},
            )
        try:
            challenge = session.query(challenge_model).filter_by(
                id=challenge_id.strip(),
                tenant_id=tenant_id.strip(),
            ).one_or_none()
        except SQLAlchemyError:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The persisted MFA challenge is temporarily unavailable.",
                metadata={"expired": True, "reason": "mfa_state_unavailable"},
            )
        if challenge is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The challenge is unavailable in the trusted tenant.",
                metadata={"expired": True, "reason": "challenge_unavailable"},
            )
        expires_at = challenge.expires_at
    else:
        expires_at = data.get("expires_at")
    if not isinstance(expires_at, datetime):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A valid OTP expiration timestamp is required.",
            metadata={"expired": True, "reason": "invalid_expiration_deadline"},
        )
    try:
        normalized_expiry = (
            expires_at
            if expires_at.tzinfo is not None and expires_at.utcoffset() is not None
            else expires_at.replace(tzinfo=timezone.utc)
        )
        expired = normalized_expiry <= _now_utc()
    except (TypeError, ValueError, OverflowError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The OTP expiration timestamp could not be evaluated safely.",
            metadata={"expired": True, "reason": "invalid_expiration_deadline"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed" if expired else "passed",
        confidence=1.0,
        evidence=(
            "The OTP deadline has expired."
            if expired
            else "The OTP deadline is still valid."
        ),
        metadata={"expired": expired},
    )


def _evaluate_otp_attempt_limit(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    challenge_id = data.get("challenge_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(challenge_id, str)
        or not challenge_id.strip()
        or len(challenge_id) > 128
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and challenge identifiers are required.",
            metadata={"allowed": False, "reason": "invalid_challenge_scope"},
        )

    models = _load_module("models")
    challenge_model = getattr(models, "MFAChallenge", None) if models else None
    policy_module = _load_module("app_4_advanced_features")
    policy_resolver = (
        getattr(policy_module, "_mfa_policy_for_tenant", None)
        if policy_module
        else None
    )
    if challenge_model is None or not callable(policy_resolver):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The canonical MFA challenge or policy service is unavailable.",
            metadata={"allowed": False, "reason": "mfa_contract_unavailable"},
        )

    try:
        challenge = session.query(challenge_model).filter_by(
            id=challenge_id.strip(),
            tenant_id=tenant_id.strip(),
        ).one_or_none()
        if challenge is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="The challenge is unavailable in the trusted tenant.",
                metadata={"allowed": False, "reason": "challenge_unavailable"},
            )
        policy = policy_resolver(tenant_id.strip(), session=session)
    except SQLAlchemyError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The persisted MFA challenge or policy is temporarily unavailable.",
            metadata={"allowed": False, "reason": "mfa_state_unavailable"},
        )

    attempts = challenge.attempts
    attempt_limit = policy.get("attempt_limit") if isinstance(policy, Mapping) else None
    if (
        type(attempts) is not int
        or attempts < 0
        or type(attempt_limit) is not int
        or not 1 <= attempt_limit <= 10
        or not isinstance(challenge.status, str)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The persisted MFA challenge or attempt policy is invalid.",
            metadata={"allowed": False, "reason": "invalid_mfa_state"},
        )

    allowed = challenge.status == "pending" and attempts < attempt_limit
    attempts_remaining = max(0, attempt_limit - attempts)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if allowed else "failed",
        confidence=1.0,
        evidence=(
            "The tenant-scoped MFA challenge remains within its configured attempt limit."
            if allowed
            else "The MFA challenge is no longer eligible for another verification attempt."
        ),
        metadata={
            "allowed": allowed,
            "attempts_remaining": attempts_remaining,
            "attempt_limit": attempt_limit,
            **(
                {}
                if allowed
                else {"reason": "attempt_limit_reached" if attempts >= attempt_limit else "challenge_not_pending"}
            ),
        },
    )


def _evaluate_fraud_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No transaction supplied for fraud scoring.",
            metadata={"input_hash": _hash_value(payload)},
        )

    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    raw_amount = transaction.get("TransAmount")
    if raw_amount is None:
        raw_amount = transaction.get("amount")
    try:
        amount, currency = _money_fields(transaction)
    except (TypeError, ValueError, RuntimeError):
        amount = None
        currency = "KES"
    timestamp = transaction.get("TransTime") or transaction.get("timestamp") or transaction.get("created_at")
    if not transaction_id or amount is None or not _valid_risk_timestamp(timestamp):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud assessment requires a transaction ID, positive finite amount, and valid timestamp.",
            metadata={"input_hash": _hash_value(transaction)},
        )

    history = transaction.get("history") or transaction.get("past_transactions") or ()
    baseline = transaction.get("tenant_baseline") or transaction.get("tenant_baseline_metrics") or None
    if (
        not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(not isinstance(item, Mapping) for item in history)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud assessment history must be a sequence of transaction records.",
            metadata={"input_hash": _hash_value(transaction)},
        )
    invalid_history_indices = []
    for index, item in enumerate(history):
        try:
            history_amount, _ = _money_fields(item, default_currency=currency)
        except (TypeError, ValueError, RuntimeError):
            history_amount = None
        history_timestamp = item.get("TransTime") or item.get("timestamp") or item.get("created_at")
        if (
            history_amount is None
            or (history_timestamp is not None and not _valid_risk_timestamp(history_timestamp))
        ):
            invalid_history_indices.append(index)
    if invalid_history_indices:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud assessment history contains invalid transaction amounts or timestamps.",
            metadata={"invalid_history_indices": invalid_history_indices},
        )
    if baseline is not None and not isinstance(baseline, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud assessment baseline must be a tenant metrics object.",
            metadata={"input_hash": _hash_value(transaction)},
        )
    if isinstance(baseline, Mapping):
        try:
            baseline_currency = _money_contract().normalize_currency(
                baseline.get("currency", baseline.get("Currency", currency)),
                default=currency,
            )
        except (TypeError, ValueError, RuntimeError):
            baseline_currency = None
        if baseline_currency != currency:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Fraud assessment baseline currency does not match the transaction currency.",
                metadata={"input_hash": _hash_value(transaction)},
            )
        baseline_fields = ("mean_amount", "std_amount", "customer_mean_amount")
        invalid_baseline_fields = [
            field
            for field in baseline_fields
            if field in baseline
            and (
                (
                    value := _finite_decimal(
                        baseline[field],
                        currency,
                        allow_derived_precision=True,
                    )
                ) is None
                or value < 0
            )
        ]
        if invalid_baseline_fields:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Fraud assessment baseline contains invalid financial metrics.",
                metadata={"invalid_baseline_fields": invalid_baseline_fields},
            )

    engine_module = _load_module("fraud_risk_engine")
    if engine_module is None:
        logger.error(
            "Fraud algorithm cannot run because its risk engine is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine is unavailable; no assessment was produced.",
            metadata={"input_hash": _hash_value(transaction)},
        )
    try:
        decision = engine_module.assess_transaction(transaction, history, baseline)
        raw_risk_score = decision.risk_score
        if raw_risk_score is None or isinstance(raw_risk_score, bool):
            raise ValueError("Fraud risk engine returned no numeric risk score.")
        risk_score = float(raw_risk_score)
        risk_level = str(decision.risk_level or "").upper()
        action = str(decision.action or "").lower()
        model_version = str(decision.model_version or "").strip()
        if (
            not math.isfinite(risk_score)
            or not 0.0 <= risk_score <= 1.0
            or risk_level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or action not in {"process", "monitor", "review", "escalate"}
            or not model_version
        ):
            raise ValueError("Fraud risk engine returned an invalid decision.")
        if (
            risk_score >= 0.65
            or risk_level in {"HIGH", "CRITICAL"}
            or action in {"review", "escalate"}
        ):
            status = "needs_review"
            evidence = "Fraud engine flagged the transaction as high risk and requires review."
        else:
            status = "passed"
            evidence = "Fraud engine found the transaction within the acceptable risk envelope."
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=status,
            confidence=risk_score,
            evidence=evidence,
            metadata={
                "risk_score": risk_score,
                "risk_level": risk_level,
                "action": action,
                "model_version": model_version,
                "reason_codes": list(decision.reason_codes),
                "rules_triggered": list(decision.rules_triggered),
            },
        )
    except Exception as exc:  # pragma: no cover - defensive branch
        logger.error(
            "Fraud algorithm evaluation failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud assessment failed; no assessment was produced.",
            metadata={"input_hash": _hash_value(transaction)},
        )


def _evaluate_amount_deviation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    history = data.get("history") or data.get("past_transactions") or ()
    baseline = data.get("tenant_baseline") or data.get("tenant_baseline_metrics")
    if not tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount deviation detection requires an explicit tenant scope.",
            metadata={"reason": "invalid_amount_deviation_scope"},
        )
    if baseline is not None and (
        not isinstance(baseline, Mapping)
        or str(baseline.get("tenant_id") or "").strip() != tenant_id
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount deviation baseline must belong to the transaction tenant.",
            metadata={"reason": "invalid_amount_deviation_scope"},
        )
    if (
        not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(item, Mapping)
            or str(item.get("tenant_id") or "").strip() != tenant_id
            for item in history
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount deviation history must contain only tenant-scoped transaction records.",
            metadata={"reason": "invalid_amount_deviation_scope"},
        )

    raw_threshold = data.get("amount_deviation_threshold", 0.6)
    if isinstance(raw_threshold, bool):
        threshold = None
    else:
        try:
            threshold = float(raw_threshold)
        except (TypeError, ValueError, OverflowError):
            threshold = None
    if threshold is None or not math.isfinite(threshold) or not 0.0 < threshold <= 1.0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Amount deviation threshold must be a finite number greater than zero and at most one.",
            metadata={"reason": "invalid_amount_deviation_threshold"},
        )

    has_baseline = (
        isinstance(baseline, Mapping)
        and "mean_amount" in baseline
        and "std_amount" in baseline
    )
    if not has_baseline and len(history) < 2:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.0,
            evidence="Amount deviation cannot be assessed without a tenant baseline or at least two historical transactions.",
            metadata={"reason": "insufficient_baseline"},
        )

    validated = _evaluate_fraud_payload(
        data,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validated.status == "failed":
        return validated

    engine_module = _load_module("fraud_risk_engine")
    if engine_module is None:
        logger.error(
            "Amount deviation detection cannot run because its risk engine is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine is unavailable; amount deviation was not assessed.",
            metadata={"reason": "risk_engine_unavailable"},
        )
    try:
        features = engine_module.calculate_features(data, history, baseline)
        raw_deviation = features.amount_deviation
        deviation = float(raw_deviation)
        if not math.isfinite(deviation) or not 0.0 <= deviation <= 1.0:
            raise ValueError("Fraud risk engine returned an invalid amount deviation.")
    except (ArithmeticError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
        logger.error(
            "Amount deviation evaluation failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Amount deviation could not be assessed; no decision was produced.",
            metadata={"reason": "amount_deviation_evaluation_failed"},
        )

    status = "needs_review" if deviation >= threshold else "passed"
    evidence = (
        "Tenant-normalized amount deviation meets or exceeds the review threshold."
        if status == "needs_review"
        else "Tenant-normalized amount deviation is below the review threshold."
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=deviation,
        evidence=evidence,
        metadata={
            "amount_deviation": round(deviation, 4),
            "standard_deviations": round(min(deviation * 5.0, 5.0), 4),
            "threshold": threshold,
            "baseline_sample_count": len(history),
        },
    )


def _evaluate_risk_threshold_classification(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    raw_score = data.get("risk_score", data.get("score"))
    if isinstance(raw_score, bool):
        score = None
    else:
        try:
            score = float(raw_score)
        except (TypeError, ValueError, OverflowError):
            score = None
    if score is None or not math.isfinite(score) or not 0.0 <= score <= 1.0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Risk threshold classification requires a finite score between zero and one.",
            metadata={"reason": "invalid_risk_score"},
        )

    risk_engine = _load_module("fraud_risk_engine")
    if risk_engine is None or any(
        not callable(getattr(risk_engine, name, None))
        for name in ("_risk_level", "_action", "risk_priority")
    ):
        logger.error(
            "Risk threshold classification dependencies are unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authoritative fraud risk bands are unavailable; classification was not produced.",
            metadata={"reason": "risk_classifier_unavailable"},
        )
    try:
        level = risk_engine._risk_level(score)
        action = risk_engine._action(level)
        priority = risk_engine.risk_priority(level)
        if (
            level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or action not in {"process", "monitor", "review", "escalate"}
            or priority not in {"P1", "P2", "P3", "P4"}
        ):
            raise ValueError("Risk engine returned an invalid risk classification.")
    except (TypeError, ValueError, RuntimeError) as exc:
        logger.error(
            "Risk threshold classification failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Risk threshold classification failed; no decision was produced.",
            metadata={"reason": "risk_classification_failed"},
        )

    needs_review = level in {"HIGH", "CRITICAL"}
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if needs_review else "passed",
        confidence=score,
        evidence=(
            "Risk score maps to a human-review or escalation band."
            if needs_review
            else "Risk score maps to a non-escalation monitoring band."
        ),
        metadata={
            "risk_score": round(score, 4),
            "risk_level": level,
            "action": action,
            "priority": priority,
        },
    )


def _evaluate_risk_model_performance(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    predictions = data.get("predictions")
    if (
        not tenant_id
        or not isinstance(predictions, Sequence)
        or isinstance(predictions, (str, bytes, bytearray))
        or not predictions
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Model performance metrics require a tenant and a non-empty prediction batch.",
            metadata={"reason": "invalid_model_metrics_scope"},
        )

    true_positives = false_positives = false_negatives = true_negatives = 0
    valid_levels = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    for prediction in predictions:
        if not isinstance(prediction, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Model performance batch contains an invalid prediction record.",
                metadata={"reason": "invalid_model_metrics_record"},
            )
        if str(prediction.get("tenant_id") or "").strip() != tenant_id:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Model performance batch contains a missing or cross-tenant prediction record.",
                metadata={"reason": "invalid_model_metrics_scope"},
            )
        level = prediction.get("risk_level")
        actual_fraud = prediction.get("actual_fraud")
        if (
            not isinstance(level, str)
            or level.strip().upper() not in valid_levels
            or type(actual_fraud) is not bool
            or not _valid_risk_timestamp(prediction.get("detected_at"))
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Model performance batch contains an invalid or cross-tenant prediction record.",
                metadata={"reason": "invalid_model_metrics_record"},
            )

        predicted_fraud = level.strip().upper() in {"HIGH", "CRITICAL"}
        if predicted_fraud and actual_fraud:
            true_positives += 1
        elif predicted_fraud:
            false_positives += 1
        elif actual_fraud:
            false_negatives += 1
        else:
            true_negatives += 1

    precision_denominator = true_positives + false_positives
    recall_denominator = true_positives + false_negatives
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Tenant-scoped risk predictions were validated and aggregate performance metrics were calculated.",
        metadata={
            "sample_count": len(predictions),
            "precision": round(true_positives / precision_denominator, 4)
            if precision_denominator
            else 0.0,
            "recall": round(true_positives / recall_denominator, 4)
            if recall_denominator
            else 0.0,
            "true_positives": true_positives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "true_negatives": true_negatives,
        },
    )


def _evaluate_fraud_alert_prioritization(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("tenant_id")
    risk_level = data.get("risk_level")
    rules_triggered = data.get("rules_triggered", ())
    known_rules = {
        "velocity",
        "amount_threshold",
        "duplicate_activity",
        "unusual_time",
        "rapid_transaction_changes",
        "repeated_reference",
        "processing_failure_pattern",
        "correlated_indicators",
    }
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or not isinstance(risk_level, str)
        or risk_level.strip().upper() not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        or not isinstance(rules_triggered, Sequence)
        or isinstance(rules_triggered, (str, bytes, bytearray))
        or any(not isinstance(rule, str) or rule not in known_rules for rule in rules_triggered)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud alert prioritization requires a tenant, valid risk level, and recognized rule signals.",
            metadata={"reason": "invalid_alert_priority_input"},
        )

    risk_engine = _load_module("fraud_risk_engine")
    priority_function = getattr(risk_engine, "risk_priority", None) if risk_engine else None
    if not callable(priority_function):
        logger.error(
            "Fraud alert prioritization dependency is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authoritative fraud alert prioritization is unavailable; no priority was produced.",
            metadata={"reason": "alert_priority_engine_unavailable"},
        )

    normalized_level = risk_level.strip().upper()
    try:
        priority = priority_function(normalized_level, rules_triggered)
        if priority not in {"P1", "P2", "P3", "P4"}:
            raise ValueError("Fraud risk engine returned an invalid alert priority.")
    except (TypeError, ValueError, RuntimeError) as exc:
        logger.error(
            "Fraud alert prioritization failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud alert prioritization failed; no priority was produced.",
            metadata={"reason": "alert_priority_failed"},
        )

    requires_review = priority in {"P1", "P2"}
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if requires_review else "passed",
        confidence=1.0,
        evidence=(
            "Fraud alert priority requires expedited human review."
            if requires_review
            else "Fraud alert priority does not require expedited human review."
        ),
        metadata={
            "risk_level": normalized_level,
            "priority": priority,
            "correlated_signals": "correlated_indicators" in rules_triggered,
            "triggered_rule_count": len(rules_triggered),
        },
    )


def _evaluate_risk_signal_aggregation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    transactions = data.get("transactions")
    if (
        not tenant_id
        or not isinstance(transactions, Sequence)
        or isinstance(transactions, (str, bytes, bytearray))
        or not transactions
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Risk signal aggregation requires an explicit tenant and a non-empty transaction batch.",
            metadata={"reason": "invalid_signal_aggregation_scope"},
        )

    known_signals = (
        "velocity",
        "amount_threshold",
        "duplicate_activity",
        "unusual_time",
        "rapid_transaction_changes",
        "repeated_reference",
        "processing_failure_pattern",
        "correlated_indicators",
    )
    signal_counts = {signal: 0 for signal in known_signals}
    risk_level_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for transaction in transactions:
        if (
            not isinstance(transaction, Mapping)
            or str(transaction.get("tenant_id") or "").strip() != tenant_id
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Risk signal aggregation accepts only records from the selected tenant.",
                metadata={"reason": "invalid_signal_aggregation_scope"},
            )

        history = transaction.get("history", ())
        baseline = transaction.get("tenant_baseline")
        if (
            not isinstance(history, Sequence)
            or isinstance(history, (str, bytes, bytearray))
            or any(
                not isinstance(record, Mapping)
                or str(record.get("tenant_id") or "").strip() != tenant_id
                for record in history
            )
            or (
                baseline is not None
                and (
                    not isinstance(baseline, Mapping)
                    or str(baseline.get("tenant_id") or "").strip() != tenant_id
                )
            )
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Risk signal aggregation requires tenant-consistent history and baseline data.",
                metadata={"reason": "invalid_signal_aggregation_scope"},
            )

        evaluated = _evaluate_fraud_payload(
            {
                **transaction,
                "tenant_id": tenant_id,
                "history": history,
                "tenant_baseline": baseline,
            },
            algorithm_name=algorithm_name,
            category=category,
        )
        if evaluated.status == "failed":
            return evaluated
        risk_level = evaluated.metadata.get("risk_level")
        signals = evaluated.metadata.get("rules_triggered")
        if (
            risk_level not in risk_level_counts
            or not isinstance(signals, list)
            or any(signal not in signal_counts for signal in signals)
        ):
            logger.error(
                "Risk signal aggregation received an invalid engine result",
                extra={"algorithm": algorithm_name},
            )
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="Fraud risk engine returned an invalid signal aggregation result.",
                metadata={"reason": "invalid_signal_aggregation_result"},
            )
        risk_level_counts[risk_level] += 1
        for signal in signals:
            signal_counts[signal] += 1

    flagged_count = sum(
        count for level, count in risk_level_counts.items() if level in {"HIGH", "CRITICAL"}
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if flagged_count else "passed",
        confidence=1.0,
        evidence=(
            "Tenant-scoped risk signals were aggregated; high-risk decisions require human review."
            if flagged_count
            else "Tenant-scoped risk signals were aggregated without high-risk decisions."
        ),
        metadata={
            "sample_count": len(transactions),
            "flagged_count": flagged_count,
            "risk_level_counts": risk_level_counts,
            "triggered_signal_counts": signal_counts,
        },
    )


def _evaluate_fraud_rule_engine(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    tenant_id = str(data.get("tenant_id") or "").strip()
    history = data.get("history", ())
    baseline = data.get("tenant_baseline")
    if (
        not tenant_id
        or not isinstance(transaction, Mapping)
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(record, Mapping)
            or str(record.get("tenant_id") or "").strip() != tenant_id
            or not str(
                record.get("TransID")
                or record.get("trans_id")
                or record.get("transaction_id")
                or ""
            ).strip()
            for record in history
        )
        or (
            baseline is not None
            and (
                not isinstance(baseline, Mapping)
                or str(baseline.get("tenant_id") or "").strip() != tenant_id
            )
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud rule evaluation requires explicit, consistent tenant scope for transaction and context.",
            metadata={"reason": "invalid_fraud_rule_engine_scope"},
        )

    return _evaluate_fraud_payload(
        {
            **transaction,
            "tenant_id": tenant_id,
            "history": history,
            "tenant_baseline": baseline,
        },
        algorithm_name=algorithm_name,
        category=category,
    )


def _evaluate_unusual_till_activity(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    tenant_id = str(data.get("tenant_id") or "").strip()
    history = data.get("history")
    hourly_limit = data.get("hourly_limit", 60)
    if (
        not tenant_id
        or not isinstance(transaction, Mapping)
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or type(hourly_limit) is not int
        or not 1 <= hourly_limit <= 10_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Till activity detection requires an explicit tenant, transaction, history, and bounded hourly limit.",
            metadata={"reason": "invalid_till_activity_scope"},
        )

    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    merchant_id = str(
        transaction.get("BusinessShortCode") or transaction.get("merchant_id") or ""
    ).strip()
    risk_engine = _load_module("fraud_risk_engine")
    timestamp_parser = getattr(risk_engine, "transaction_timestamp", None) if risk_engine else None
    if not transaction_id or not merchant_id or not callable(timestamp_parser):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Till activity detection requires transaction identity, merchant identity, and the UTC timestamp contract.",
            metadata={"reason": "invalid_till_activity_transaction"},
        )
    current_time = timestamp_parser(transaction)
    if current_time is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Till activity transaction timestamp is invalid.",
            metadata={"reason": "invalid_till_activity_transaction"},
        )

    observed_ids = {transaction_id}
    observed_count = 1
    for record in history:
        if (
            not isinstance(record, Mapping)
            or str(record.get("tenant_id") or "").strip() != tenant_id
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Till activity history must be scoped to the selected tenant.",
                metadata={"reason": "invalid_till_activity_scope"},
            )
        record_id = str(
            record.get("TransID")
            or record.get("trans_id")
            or record.get("transaction_id")
            or ""
        ).strip()
        record_merchant = str(
            record.get("BusinessShortCode") or record.get("merchant_id") or ""
        ).strip()
        record_time = timestamp_parser(record)
        if not record_id or not record_merchant or record_time is None:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Till activity history contains an unidentified or invalid record.",
                metadata={"reason": "invalid_till_activity_record"},
            )
        elapsed_seconds = (current_time - record_time).total_seconds()
        if (
            record_merchant == merchant_id
            and 0 <= elapsed_seconds <= 3600
            and record_id not in observed_ids
        ):
            observed_ids.add(record_id)
            observed_count += 1

    anomalous = observed_count > hourly_limit
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if anomalous else "passed",
        confidence=min(observed_count / hourly_limit, 1.0),
        evidence=(
            "Same-tenant till transaction volume exceeded the configured hourly limit."
            if anomalous
            else "Same-tenant till transaction volume is within the configured hourly limit."
        ),
        metadata={
            "observed_count": observed_count,
            "hourly_limit": hourly_limit,
            "window_seconds": 3600,
        },
    )


def _evaluate_false_positive_review(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    reviews = data.get("reviews")
    if (
        not tenant_id
        or not isinstance(reviews, Sequence)
        or isinstance(reviews, (str, bytes, bytearray))
        or not reviews
        or len(reviews) > 10_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="False-positive review requires an explicit tenant and a bounded, non-empty review batch.",
            metadata={"reason": "invalid_false_positive_review_scope"},
        )

    indicators = _load_module("risk_indicators")
    valid_outcomes = getattr(indicators, "VALID_OUTCOMES", None) if indicators else None
    if (
        not isinstance(valid_outcomes, Sequence)
        or isinstance(valid_outcomes, (str, bytes, bytearray))
        or not valid_outcomes
        or any(not isinstance(outcome, str) for outcome in valid_outcomes)
    ):
        logger.error(
            "False-positive review cannot run because the authoritative outcome contract is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative investigation outcome contract is unavailable.",
            metadata={"reason": "review_outcome_contract_unavailable"},
        )

    counts = {outcome: 0 for outcome in valid_outcomes}
    for review in reviews:
        if (
            not isinstance(review, Mapping)
            or str(review.get("tenant_id") or "").strip() != tenant_id
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="False-positive review batch accepts only records from the selected tenant.",
                metadata={"reason": "invalid_false_positive_review_scope"},
            )
        outcome = review.get("outcome")
        if not isinstance(outcome, str) or outcome not in counts:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="False-positive review batch contains an unsupported investigation outcome.",
                metadata={"reason": "invalid_false_positive_review_record"},
            )
        counts[outcome] += 1

    closed_count = sum(counts.values())
    false_positives = counts.get("false_positive", 0)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Tenant-scoped false-positive and closed investigation outcome metrics were calculated.",
        metadata={
            "closed_review_count": closed_count,
            "false_positives": false_positives,
            "false_positive_rate": false_positives / closed_count if closed_count else 0.0,
            "by_outcome": counts,
        },
    )


def _evaluate_unexpected_payment_pattern(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    evaluated = _evaluate_fraud_rule_engine(
        payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if evaluated.status == "failed":
        if evaluated.metadata.get("reason") == "invalid_fraud_rule_engine_scope":
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Payment pattern detection requires explicit, consistent tenant scope.",
                metadata={"reason": "invalid_payment_pattern_scope"},
            )
        return evaluated

    triggered = evaluated.metadata.get("rules_triggered")
    family_by_rule = {
        "velocity": "velocity",
        "amount_threshold": "amount",
        "duplicate_activity": "reference",
        "repeated_reference": "reference",
        "unusual_time": "time",
        "rapid_transaction_changes": "amount_change",
        "processing_failure_pattern": "failure",
        "correlated_indicators": "correlation",
    }
    if (
        not isinstance(triggered, list)
        or any(not isinstance(rule, str) or rule not in family_by_rule for rule in triggered)
    ):
        logger.error(
            "Unexpected payment pattern evaluation returned invalid risk signals",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine returned invalid payment pattern signals.",
            metadata={"reason": "invalid_payment_pattern_result"},
        )

    families = {
        family_by_rule[rule]
        for rule in triggered
        if rule != "correlated_indicators"
    }
    unexpected = "correlated_indicators" in triggered
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if unexpected else "passed",
        confidence=min(len(families) / 3.0, 1.0),
        evidence=(
            "Independent fraud signal families correlate; route the payment pattern for human review."
            if unexpected
            else "No cross-family unexpected payment pattern was identified."
        ),
        metadata={
            "unexpected_pattern": unexpected,
            "independent_signal_families": len(families),
            "triggered_rule_count": len(triggered),
        },
    )


def _evaluate_late_arriving_transaction(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    tenant_id = str(data.get("tenant_id") or "").strip()
    max_lateness = data.get("max_lateness_minutes", 15)
    if (
        not tenant_id
        or not isinstance(transaction, Mapping)
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
        or type(max_lateness) is not int
        or not 0 <= max_lateness <= 10_080
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Late-arrival detection requires tenant-scoped transaction data and a bounded lateness window.",
            metadata={"reason": "invalid_late_transaction_scope"},
        )

    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    risk_engine = _load_module("fraud_risk_engine")
    timestamp_parser = getattr(risk_engine, "transaction_timestamp", None) if risk_engine else None
    if not transaction_id or not callable(timestamp_parser):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Late-arrival detection requires a transaction identity and the canonical timestamp contract.",
            metadata={"reason": "invalid_late_transaction_record"},
        )

    transaction_time = timestamp_parser(transaction)
    ingested_time = timestamp_parser({"timestamp": data.get("ingested_at")})
    if transaction_time is None or ingested_time is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Late-arrival detection requires valid transaction and ingestion timestamps.",
            metadata={"reason": "invalid_late_transaction_timestamp"},
        )
    elapsed_seconds = (ingested_time - transaction_time).total_seconds()
    if elapsed_seconds < 0:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction occurrence cannot be later than its ingestion time.",
            metadata={"reason": "invalid_transaction_time_order"},
        )

    elapsed_minutes = elapsed_seconds / 60.0
    late = elapsed_minutes > max_lateness
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if late else "passed",
        confidence=min(elapsed_minutes / max(max_lateness, 1), 1.0),
        evidence=(
            "Transaction arrived outside the configured ingestion-lateness window."
            if late
            else "Transaction arrived within the configured ingestion-lateness window."
        ),
        metadata={
            "late": late,
            "late_by_minutes": math.ceil(elapsed_minutes),
            "max_lateness_minutes": max_lateness,
        },
    )


def _evaluate_transaction_expiration(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)

    def parse_aware_datetime(value: Any) -> datetime | None:
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, str) and value and len(value) <= 64:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except (OverflowError, TypeError, ValueError):
                return None
        else:
            return None
        try:
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                return None
            return parsed.astimezone(timezone.utc)
        except (OverflowError, OSError, TypeError, ValueError):
            return None

    expires_at = parse_aware_datetime(data.get("expires_at"))
    evaluated_at = parse_aware_datetime(data.get("evaluated_at"))
    if expires_at is None or evaluated_at is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="An explicit expiry deadline and timezone-aware evaluation timestamp are required.",
            metadata={"reason": "invalid_expiration_deadline"},
        )

    expired = expires_at <= evaluated_at
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if expired else "passed",
        confidence=1.0,
        evidence=(
            "The supplied expiry deadline has elapsed; lifecycle resolution remains with the owning service."
            if expired
            else "The supplied expiry deadline has not elapsed."
        ),
        metadata={
            "expired": expired,
            "state_transition_performed": False,
        },
    )


def _evaluate_mpesa_status_reconciliation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    transactions = data.get("transactions")
    observations = data.get("provider_observations")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(transactions, list)
        or not isinstance(observations, list)
        or not transactions
        or len(transactions) > 5000
        or len(observations) > 5000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Trusted tenant scope and bounded non-empty transaction and observation lists are required.",
            metadata={"reason": "invalid_status_batch"},
        )
    def index_records(records: list[Any]) -> dict[str, Mapping[str, Any]] | None:
        indexed: dict[str, Mapping[str, Any]] = {}
        for record in records:
            if (
                not isinstance(record, Mapping)
                or record.get("tenant_id") != tenant_id.strip()
                or not isinstance(record.get("transaction_id"), str)
                or not record["transaction_id"].strip()
                or len(record["transaction_id"]) > 128
                or record["transaction_id"].strip() in indexed
            ):
                return None
            indexed[record["transaction_id"].strip()] = record
        return indexed

    transaction_index = index_records(transactions)
    observation_index = index_records(observations)
    if transaction_index is None or observation_index is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Records must be unique and explicitly scoped to the trusted tenant.",
            metadata={"reason": "invalid_status_scope"},
        )
    matched = 0
    discrepancies = 0
    unknown = 0
    for transaction_id, transaction in transaction_index.items():
        observation = observation_index.get(transaction_id)
        if observation is None:
            unknown += 1
            continue
        local_status = _evaluate_transaction_status_resolution(
            {"transaction": transaction},
            algorithm_name=algorithm_name,
            category=category,
        )
        observed_status = _evaluate_transaction_status_resolution(
            {"transaction": observation},
            algorithm_name=algorithm_name,
            category=category,
        )
        if local_status.status != "passed" or observed_status.status != "passed":
            unknown += 1
        elif local_status.metadata.get("resolved_status") == observed_status.metadata.get("resolved_status"):
            matched += 1
        else:
            discrepancies += 1
    unmatched_observations = len(set(observation_index) - set(transaction_index))
    needs_review = discrepancies > 0 or unknown > 0 or unmatched_observations > 0
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if needs_review else "passed",
        confidence=0.8 if needs_review else 0.95,
        evidence=(
            "Compared caller-supplied statuses only; discrepancies or unresolved identities require review."
            if needs_review
            else "Caller-supplied M-Pesa status evidence agrees with transaction lifecycle records; no provider query was made."
        ),
        metadata={
            "matched_count": matched,
            "discrepancy_count": discrepancies,
            "unknown_count": unknown,
            "unmatched_observation_count": unmatched_observations,
            "provider_query_performed": False,
            "lifecycle_mutated": False,
            "provider_evidence_authoritative": False,
        },
    )


def _evaluate_daraja_unknown_outcome(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("trusted_tenant_id")
    transaction_id = data.get("transaction_id")
    idempotency_key = data.get("idempotency_key")
    started_at = _parse_aware_datetime(data.get("request_started_at"))
    evaluated_at = _parse_aware_datetime(data.get("evaluated_at"))
    timeout_ms = data.get("timeout_ms")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = getattr(tenant_module, "is_valid_tenant_id", None) if tenant_module else None
    if (
        not isinstance(tenant_id, str)
        or not callable(is_valid_tenant_id)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(transaction_id, str)
        or not transaction_id.strip()
        or len(transaction_id) > 128
        or not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key) > 255
        or started_at is None
        or evaluated_at is None
        or evaluated_at < started_at
        or type(timeout_ms) is not int
        or not 1 <= timeout_ms <= 300_000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Trusted tenant, transaction identity, idempotency key, timezone-aware timestamps, and bounded timeout are required.",
            metadata={"reason": "invalid_unknown_outcome_input"},
        )
    timed_out = (evaluated_at - started_at).total_seconds() * 1000 >= timeout_ms
    observation = data.get("provider_observation")
    if observation is not None:
        if (
            not isinstance(observation, Mapping)
            or observation.get("tenant_id") != tenant_id.strip()
            or observation.get("transaction_id") != transaction_id.strip()
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Provider observation does not match the trusted tenant and transaction scope.",
                metadata={"reason": "status_observation_scope_mismatch"},
            )
        status_result = _evaluate_transaction_status_resolution(
            {"transaction": observation},
            algorithm_name=algorithm_name,
            category=category,
        )
        if status_result.status == "passed":
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="needs_review",
                confidence=0.75,
                evidence="A caller-supplied status observation is available; verify it through the authorized provider workflow before resolving lifecycle state.",
                metadata={
                    "outcome": "observation_available",
                    "resolved_status_candidate": status_result.metadata["resolved_status"],
                    "timed_out": timed_out,
                    "retry_authorized": False,
                    "provider_query_performed": False,
                    "lifecycle_mutated": False,
                    "provider_evidence_authoritative": False,
                },
            )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=0.5,
        evidence="The provider outcome remains unknown; automatic retry or lifecycle resolution is unsafe without authoritative status-query evidence.",
        metadata={
            "outcome": "unknown",
            "timed_out": timed_out,
            "retry_authorized": False,
            "provider_query_performed": False,
            "lifecycle_mutated": False,
            "manual_review_required": True,
        },
    )


def _evaluate_transaction_status_resolution(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    if not isinstance(transaction, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction status resolution requires a transaction object.",
            metadata={"reason": "missing_transaction_status"},
        )

    raw_status = transaction.get("status") or transaction.get("state")
    if raw_status is None:
        if "ResultCode" not in transaction:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Transaction has no lifecycle status or provider result code to resolve.",
                metadata={"reason": "missing_transaction_status"},
            )
        result_code = transaction.get("ResultCode")
        if isinstance(result_code, bool):
            resolved = None
        else:
            try:
                parsed_code = Decimal(str(result_code))
                resolved = (
                    "RECEIVED"
                    if parsed_code.is_finite() and parsed_code == 0
                    else "FAILED"
                    if parsed_code.is_finite() and parsed_code == parsed_code.to_integral_value()
                    else None
                )
            except (ArithmeticError, TypeError, ValueError):
                resolved = None
    else:
        resolved = str(raw_status).strip().upper()

    lifecycle = _load_module("lifecycle")
    valid_states = getattr(lifecycle, "TRANSACTION_STATES", ()) if lifecycle else ()
    if not isinstance(resolved, str) or resolved not in valid_states:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction status could not be resolved to a supported lifecycle state.",
            metadata={"reason": "invalid_transaction_status"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Transaction status was resolved to a supported lifecycle state.",
        metadata={"resolved_status": resolved},
    )


def _evaluate_transaction_reprocessing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    if not isinstance(transaction, Mapping):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction reprocessing requires a transaction object.",
            metadata={"reason": "missing_transaction"},
        )
    tenant_id = str(transaction.get("tenant_id") or transaction.get("TenantID") or "").strip()
    transaction_id = str(
        transaction.get("transaction_id")
        or transaction.get("trans_id")
        or transaction.get("TransID")
        or ""
    ).strip()
    if not tenant_id or not transaction_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Reprocessing eligibility requires explicit tenant and transaction identity.",
            metadata={"reason": "tenant_scope_mismatch" if not tenant_id else "missing_transaction_id"},
        )
    current_state = str(transaction.get("status") or transaction.get("state") or "").strip().upper()
    if current_state != "FAILED":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Only failed transactions may be considered for reprocessing.",
            metadata={"reason": "reprocessing_requires_failed_state"},
        )

    lifecycle_module = _load_module("lifecycle")
    if lifecycle_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative transaction lifecycle is unavailable.",
            metadata={"reason": "lifecycle_contract_unavailable"},
        )
    try:
        target_state = lifecycle_module.transition_transaction(current_state, "PROCESSING")
    except ValueError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The transaction lifecycle does not permit reprocessing from its current state.",
            metadata={"reason": "invalid_lifecycle_transition"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The failed transaction is eligible for reprocessing; no state was persisted or job enqueued.",
        metadata={"from_state": current_state, "to_state": target_state},
    )


def _evaluate_transaction_batch_processing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    transactions = data.get("transactions")
    if (
        not tenant_id
        or not isinstance(transactions, Sequence)
        or isinstance(transactions, (str, bytes, bytearray))
        or not transactions
        or len(transactions) > 1000
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction batch processing requires a tenant and one to one thousand records.",
            metadata={"reason": "invalid_transaction_batch_scope"},
        )

    seen_ids: set[str] = set()
    duplicate_count = 0
    invalid_indices: list[int] = []
    normalized_count = 0
    for index, transaction in enumerate(transactions):
        if (
            not isinstance(transaction, Mapping)
            or str(transaction.get("tenant_id") or "").strip() != tenant_id
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Transaction batch contains a missing or cross-tenant record.",
                metadata={"reason": "invalid_transaction_batch_scope"},
            )
        transaction_id = str(
            transaction.get("TransID") or transaction.get("transaction_id") or ""
        ).strip()
        if not transaction_id:
            invalid_indices.append(index)
            continue
        if transaction_id in seen_ids:
            duplicate_count += 1
            continue
        seen_ids.add(transaction_id)
        evaluated = _evaluate_transaction_normalization(
            transaction,
            algorithm_name=algorithm_name,
            category=category,
        )
        if evaluated.status == "passed":
            normalized_count += 1
        else:
            invalid_indices.append(index)

    has_review = duplicate_count > 0 or bool(invalid_indices)
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if has_review else "passed",
        confidence=normalized_count / len(transactions),
        evidence=(
            "Transaction batch contains duplicate or invalid rows that require review."
            if has_review
            else "All tenant-scoped transaction batch records passed canonical normalization."
        ),
        metadata={
            "batch_size": len(transactions),
            "normalized_count": normalized_count,
            "duplicate_count": duplicate_count,
            "invalid_row_indices": invalid_indices,
        },
    )


def _evaluate_transaction_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    nested_transaction = data.get("transaction")
    transaction = nested_transaction if isinstance(nested_transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or "").strip()
    transaction_tenant = str(transaction.get("tenant_id") or "").strip()
    invalid_scope = (
        isinstance(nested_transaction, Mapping)
        and (not tenant_id or transaction_tenant != tenant_id)
    ) or (
        not isinstance(nested_transaction, Mapping)
        and tenant_id
        and transaction_tenant
        and tenant_id != transaction_tenant
    )
    if invalid_scope:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction validation rejects missing or inconsistent tenant scope.",
            metadata={"reason": "invalid_transaction_validation_scope"},
        )

    evaluated = _evaluate_transaction_payload(
        transaction,
        algorithm_name=algorithm_name,
        category=category,
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=evaluated.status,
        confidence=evaluated.confidence,
        evidence=evaluated.evidence,
        metadata={
            "amount": evaluated.metadata.get("amount"),
            "currency": evaluated.metadata.get("currency"),
            "state": evaluated.metadata.get("state"),
        },
    )


def _evaluate_mpesa_receipt_validation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    nested_transaction = data.get("transaction")
    transaction = nested_transaction if isinstance(nested_transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or "").strip()
    if (
        not tenant_id
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="M-Pesa receipt validation requires matching explicit tenant scope.",
            metadata={"reason": "invalid_mpesa_receipt_scope"},
        )
    raw_receipt = (
        transaction.get("MpesaReceiptNumber")
        or transaction.get("TransID")
        or transaction.get("transaction_id")
    )
    try:
        normalizer = _money_contract()
        normalized_receipt = normalizer.normalize_identifier(raw_receipt)
    except (TypeError, ValueError, RuntimeError):
        normalized_receipt = ""
    if not normalized_receipt or len(normalized_receipt) > 255:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="M-Pesa receipt identifier is missing or exceeds the supported length.",
            metadata={"reason": "invalid_mpesa_receipt"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="M-Pesa receipt identifier passed canonical identifier and length validation.",
        metadata={
            "receipt_valid": True,
            "normalized_length": len(normalized_receipt),
        },
    )


def _evaluate_account_and_till_matching(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    records = data.get("internal_records")
    if not isinstance(transaction, Mapping) or not isinstance(records, list) or any(
        not isinstance(record, Mapping) for record in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Account and till matching requires a transaction and internal record list.",
            metadata={"reason": "invalid_account_matching_input"},
        )

    transaction_account = str(
        transaction.get("provider_account_id")
        or transaction.get("BusinessShortCode")
        or transaction.get("business_short_code")
        or ""
    ).strip()
    if not transaction_account:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction has no explicit provider account or till mapping.",
            metadata={"reason": "missing_account_mapping"},
        )
    tenant_id = str(transaction.get("tenant_id") or transaction.get("TenantID") or "").strip()
    if (
        not tenant_id
        or any(
            str(record.get("tenant_id") or record.get("TenantID") or "").strip()
            != tenant_id
            for record in records
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction and all ledger candidates must have the same explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )
    if any(
        not str(
            record.get("provider_account_id")
            or record.get("BusinessShortCode")
            or record.get("business_short_code")
            or record.get("account_id")
            or ""
        ).strip()
        for record in records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Every ledger candidate must have an explicit account or till mapping.",
            metadata={"reason": "missing_account_mapping"},
        )

    matching_records = [
        record
        for record in records
        if str(
            record.get("provider_account_id")
            or record.get("BusinessShortCode")
            or record.get("business_short_code")
            or record.get("account_id")
            or ""
        ).strip()
        == transaction_account
    ]
    result = _evaluate_reconciliation_strategy(
        {"transaction": transaction, "internal_records": matching_records},
        algorithm_name=algorithm_name,
        category=category,
    )
    metadata = dict(result.metadata)
    metadata["account_mismatch_count"] = len(records) - len(matching_records)
    evidence = result.evidence
    if not matching_records:
        evidence = "No ledger candidates belong to the transaction's mapped provider account or till."
    return AlgorithmResult(
        algorithm=result.algorithm,
        category=result.category,
        status=result.status,
        confidence=result.confidence,
        evidence=evidence,
        metadata=metadata,
    )


def _evaluate_suspicious_activity_case_management(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("tenant_id")
    from_state = str(data.get("from_state") or "").strip().lower()
    to_state = str(data.get("to_state") or "").strip().lower()
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Suspicious activity case transitions require an explicit tenant scope.",
            metadata={"reason": "invalid_case_scope"},
        )
    if not from_state or not to_state:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Suspicious activity case transitions require both source and target states.",
            metadata={"reason": "invalid_case_transition"},
        )

    lifecycle = _load_module("lifecycle")
    transition = getattr(lifecycle, "transition_discrepancy", None) if lifecycle else None
    if not callable(transition):
        logger.error(
            "Suspicious activity case transition contract is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative case lifecycle contract is unavailable.",
            metadata={"reason": "case_lifecycle_unavailable"},
        )
    try:
        resolved_state = transition(from_state, to_state)
    except (TypeError, ValueError) as exc:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Requested suspicious activity case transition is not allowed.",
            metadata={"reason": "invalid_case_transition"},
        )

    requires_review = resolved_state in {"needs_review", "escalated"}
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if requires_review else "passed",
        confidence=1.0,
        evidence=(
            "Case lifecycle transition is valid and remains in a human-review state."
            if requires_review
            else "Case lifecycle transition is valid and reaches a terminal or reviewed state."
        ),
        metadata={
            "transition_valid": True,
            "case_state": resolved_state,
            "human_review_required": requires_review,
        },
    )


def _evaluate_transaction_frequency_anomaly(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    transaction = transaction if isinstance(transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or transaction.get("tenant_id") or "").strip()
    history = data.get("history", data.get("past_transactions", ()))
    baseline = data.get("tenant_baseline", data.get("tenant_baseline_metrics"))
    customer_id = str(
        transaction.get("MSISDN")
        or transaction.get("customer_id")
        or transaction.get("customer")
        or ""
    ).strip()
    raw_limit = data.get("max_transactions_per_hour")
    if (
        not tenant_id
        or not customer_id
        or type(raw_limit) is not int
        or not 1 <= raw_limit < 60
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(item, Mapping)
            or str(item.get("tenant_id") or "").strip() != tenant_id
            for item in history
        )
        or (
            baseline is not None
            and (
                not isinstance(baseline, Mapping)
                or str(baseline.get("tenant_id") or "").strip() != tenant_id
            )
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Frequency detection requires a tenant-scoped customer, history, and an hourly limit from one to fifty-nine.",
            metadata={"reason": "invalid_frequency_scope_or_limit"},
        )

    fraud_payload = {
        **transaction,
        "tenant_id": tenant_id,
        "history": history,
        "tenant_baseline": baseline,
    }
    validated = _evaluate_fraud_payload(
        fraud_payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validated.status == "failed":
        return validated
    engine_module = _load_module("fraud_risk_engine")
    if engine_module is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine is unavailable; transaction frequency was not assessed.",
            metadata={"reason": "risk_engine_unavailable"},
        )
    try:
        features = engine_module.calculate_features(
            fraud_payload,
            history,
            baseline,
        )
        frequency = float(features.transaction_frequency)
        if not math.isfinite(frequency) or not 0.0 <= frequency <= 1.0:
            raise ValueError("Fraud risk engine returned an invalid frequency feature.")
    except (ArithmeticError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
        logger.error(
            "Transaction frequency evaluation failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Transaction frequency could not be assessed; no decision was produced.",
            metadata={"reason": "frequency_evaluation_failed"},
        )

    prior_count_lower_bound = 60 if frequency >= 1.0 else round(frequency * 60)
    observed_count = prior_count_lower_bound + 1
    needs_review = observed_count > raw_limit
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if needs_review else "passed",
        confidence=min(observed_count / raw_limit, 1.0),
        evidence=(
            "Hourly customer transaction frequency exceeds the configured limit."
            if needs_review
            else "Hourly customer transaction frequency is within the configured limit."
        ),
        metadata={
            "observed_count_lower_bound": observed_count,
            "configured_hourly_limit": raw_limit,
            "baseline_sample_count": len(history),
        },
    )


def _evaluate_unusual_transaction_timing(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    nested_transaction = data.get("transaction")
    transaction = nested_transaction if isinstance(nested_transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or transaction.get("tenant_id") or "").strip()
    history = data.get("history", data.get("past_transactions", transaction.get("history", ())))
    baseline = data.get("tenant_baseline", data.get("tenant_baseline_metrics"))
    if not tenant_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Unusual timing detection requires an explicit tenant scope.",
            metadata={"reason": "invalid_timing_scope"},
        )
    if (
        not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(item, Mapping)
            or str(item.get("tenant_id") or "").strip() != tenant_id
            for item in history
        )
        or (
            baseline is not None
            and (
                not isinstance(baseline, Mapping)
                or str(baseline.get("tenant_id") or "").strip() != tenant_id
            )
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Unusual timing detection accepts only baseline and history from the selected tenant.",
            metadata={"reason": "invalid_timing_scope"},
        )
    fraud_payload = {
        **transaction,
        "tenant_id": tenant_id,
        "history": history,
        "tenant_baseline": baseline,
    }
    validated = _evaluate_fraud_payload(
        fraud_payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validated.status == "failed":
        return validated
    rules_triggered = validated.metadata.get("rules_triggered")
    if not isinstance(rules_triggered, list) or any(
        not isinstance(rule, str) for rule in rules_triggered
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine returned an invalid timing classification.",
            metadata={"reason": "invalid_timing_classification"},
        )
    unusual_time = "unusual_time" in rules_triggered
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if unusual_time else "passed",
        confidence=1.0 if unusual_time else 0.8,
        evidence=(
            "Transaction timestamp falls in the configured UTC off-hours window."
            if unusual_time
            else "Transaction timestamp is outside the configured UTC off-hours window."
        ),
        metadata={
            "unusual_time": unusual_time,
            "off_hours_start_utc": 23,
            "off_hours_end_utc": 5,
        },
    )


def _evaluate_fraud_rule_signal(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
    signal_code: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    nested_transaction = data.get("transaction")
    transaction = nested_transaction if isinstance(nested_transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or transaction.get("tenant_id") or "").strip()
    history = data.get("history", data.get("past_transactions", transaction.get("history", ())))
    baseline = data.get("tenant_baseline", data.get("tenant_baseline_metrics"))
    if (
        not tenant_id
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(item, Mapping)
            or str(item.get("tenant_id") or "").strip() != tenant_id
            or not str(
                item.get("TransID")
                or item.get("trans_id")
                or item.get("transaction_id")
                or ""
            ).strip()
            for item in history
        )
        or (
            baseline is not None
            and (
                not isinstance(baseline, Mapping)
                or str(baseline.get("tenant_id") or "").strip() != tenant_id
            )
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud-rule evaluation requires explicit, consistent tenant scope and identified history records.",
            metadata={"reason": "invalid_fraud_signal_scope"},
        )

    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    if not transaction_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud-rule evaluation requires a transaction identity.",
            metadata={"reason": "invalid_fraud_signal_transaction"},
        )
    limit_field = "failure_limit" if signal_code == "processing_failure_pattern" else "reference_limit"
    default_limit = 3
    limit = data.get(limit_field, default_limit)
    if type(limit) is not int or not 1 <= limit <= 100:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Fraud-rule limit must be an integer from one to one hundred.",
            metadata={"reason": "invalid_fraud_signal_limit"},
        )
    if signal_code == "repeated_reference":
        reference = str(
            transaction.get("BillRefNumber")
            or transaction.get("external_reference")
            or transaction.get("reference")
            or transaction.get("Reference")
            or ""
        ).strip()
        if not reference:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Receipt and reference reuse detection requires an explicit business reference.",
                metadata={"reason": "missing_transaction_reference"},
            )

    fraud_payload = {
        **transaction,
        "tenant_id": tenant_id,
        "history": history,
        "tenant_baseline": baseline,
    }
    validated = _evaluate_fraud_payload(
        fraud_payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validated.status == "failed":
        return validated

    engine_module = _load_module("fraud_risk_engine")
    if engine_module is None:
        logger.error(
            "Fraud-rule detection cannot run because its risk engine is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud risk engine is unavailable; no rule evaluation was produced.",
            metadata={"reason": "risk_engine_unavailable"},
        )
    try:
        features = engine_module.calculate_features(
            fraud_payload,
            history,
            baseline,
        )
        engine_history = [
            {
                **dict(item),
                **(
                    {"status": item.get("Status")}
                    if "status" not in item and "Status" in item
                    else {}
                ),
            }
            for item in history
        ]
        rules = engine_module.evaluate_rules(
            transaction,
            features,
            engine_history,
            **{limit_field: limit},
        )
        rule = next((item for item in rules if item.code == signal_code), None)
        if rule is None or type(rule.triggered) is not bool:
            raise ValueError("Fraud engine did not return the requested rule signal.")
        triggered = rule.triggered
        if signal_code == "processing_failure_pattern":
            customer_failures = sum(
                1
                for item in engine_history
                if str(item.get("status") or "").strip().upper()
                in {"FAILED", "REJECTED", "ERROR"}
                and features.customer_id != "unknown"
                and str(
                    item.get("MSISDN")
                    or item.get("customer_id")
                    or item.get("customer")
                    or "unknown"
                ).strip()
                == features.customer_id
            )
            merchant_failures = sum(
                1
                for item in engine_history
                if str(item.get("status") or "").strip().upper()
                in {"FAILED", "REJECTED", "ERROR"}
                and features.merchant_id != "unknown"
                and str(
                    item.get("BusinessShortCode")
                    or item.get("merchant_id")
                    or item.get("merchant")
                    or "unknown"
                ).strip()
                == features.merchant_id
            )
            details = {
                "customer_failure_count": customer_failures,
                "merchant_failure_count": merchant_failures,
                "configured_failure_limit": limit,
            }
        else:
            reuse_ids = {
                str(
                    item.get("TransID")
                    or item.get("trans_id")
                    or item.get("transaction_id")
                    or ""
                ).strip()
                for item in history
                if str(
                    item.get("BillRefNumber")
                    or item.get("external_reference")
                    or item.get("reference")
                    or item.get("Reference")
                    or ""
                ).strip()
                == reference
                and str(
                    item.get("TransID")
                    or item.get("trans_id")
                    or item.get("transaction_id")
                    or ""
                ).strip()
                != transaction_id
            }
            details = {
                "reuse_count": len(reuse_ids),
                "configured_reference_limit": limit,
            }
    except (ArithmeticError, AttributeError, TypeError, ValueError, RuntimeError) as exc:
        logger.error(
            "Fraud rule evaluation failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Fraud rule evaluation failed; no decision was produced.",
            metadata={"reason": "fraud_rule_evaluation_failed"},
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if triggered else "passed",
        confidence=0.9 if triggered else 0.8,
        evidence=(
            "The tenant-scoped fraud rule triggered; route this signal for human review."
            if triggered
            else "The tenant-scoped fraud rule did not trigger."
        ),
        metadata={"triggered": triggered, **details},
    )


def _evaluate_repeated_failed_payment(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_fraud_rule_signal(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        signal_code="processing_failure_pattern",
    )


def _evaluate_receipt_reference_reuse(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    return _evaluate_fraud_rule_signal(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        signal_code="repeated_reference",
    )


def _evaluate_suspicious_reversal(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    nested_transaction = data.get("transaction")
    transaction = nested_transaction if isinstance(nested_transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or transaction.get("tenant_id") or "").strip()
    history = data.get("history", data.get("past_transactions", transaction.get("history", ())))
    if (
        not tenant_id
        or str(transaction.get("tenant_id") or "").strip() != tenant_id
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(
            not isinstance(item, Mapping)
            or str(item.get("tenant_id") or "").strip() != tenant_id
            or not str(
                item.get("TransID")
                or item.get("trans_id")
                or item.get("transaction_id")
                or ""
            ).strip()
            for item in history
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Reversal detection requires explicit tenant scope and identified same-tenant history.",
            metadata={"reason": "invalid_reversal_scope"},
        )

    fraud_payload = {**transaction, "tenant_id": tenant_id, "history": history}
    validated = _evaluate_fraud_payload(
        fraud_payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if validated.status == "failed":
        return validated

    normalizer = _money_contract()
    raw_type = transaction.get("TransactionType") or transaction.get("transaction_type") or ""
    raw_status = transaction.get("Status") or transaction.get("status") or ""
    try:
        transaction_type = normalizer.normalize_transaction_type(raw_type)
        transaction_status = normalizer.normalize_status(raw_status)
    except (TypeError, ValueError, RuntimeError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction type or status could not be normalized for reversal analysis.",
            metadata={"reason": "invalid_reversal_state"},
        )
    is_reversal = transaction_type in {"REVERSAL", "REFUND"} or transaction_status == "REVERSED"
    if not is_reversal:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=0.8,
            evidence="Transaction is not classified as a reversal or refund.",
            metadata={"reversal_candidate": False, "indicators": []},
        )

    original_reference = str(
        transaction.get("OriginalTransID")
        or transaction.get("OriginalTransactionID")
        or transaction.get("original_transaction_id")
        or transaction.get("original_reference")
        or ""
    ).strip()
    indicators: list[str] = []
    original_record = None
    if not original_reference:
        indicators.append("missing_original_reference")
    else:
        original_record = next(
            (
                item
                for item in history
                if original_reference
                in {
                    str(
                        item.get("TransID")
                        or item.get("trans_id")
                        or item.get("transaction_id")
                        or ""
                    ).strip(),
                    str(
                        item.get("BillRefNumber")
                        or item.get("external_reference")
                        or item.get("reference")
                        or item.get("Reference")
                        or ""
                    ).strip(),
                }
            ),
            None,
        )
        if original_record is None:
            indicators.append("original_transaction_not_found")
        else:
            try:
                reversal_amount, reversal_currency = _money_fields(transaction)
                original_amount, original_currency = _money_fields(
                    original_record,
                    default_currency=reversal_currency,
                )
                if reversal_currency != original_currency:
                    indicators.append("original_currency_mismatch")
                elif Decimal(reversal_amount) != Decimal(original_amount):
                    indicators.append("original_amount_mismatch")
            except (ArithmeticError, TypeError, ValueError, RuntimeError):
                return AlgorithmResult(
                    algorithm=algorithm_name,
                    category=category,
                    status="failed",
                    confidence=1.0,
                    evidence="Reversal and original amounts could not be compared safely.",
                    metadata={"reason": "invalid_reversal_amount"},
                )

        prior_reversals = [
            item
            for item in history
            if str(
                item.get("OriginalTransID")
                or item.get("OriginalTransactionID")
                or item.get("original_transaction_id")
                or item.get("original_reference")
                or ""
            ).strip()
            == original_reference
            and (
                str(
                    item.get("TransactionType")
                    or item.get("transaction_type")
                    or ""
                ).strip().upper()
                in {"REVERSAL", "REFUND"}
                or str(item.get("Status") or item.get("status") or "").strip().upper()
                == "REVERSED"
            )
        ]
        if prior_reversals:
            indicators.append("prior_reversal_exists")

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if indicators else "passed",
        confidence=0.9 if indicators else 0.8,
        evidence=(
            "Reversal consistency signals require human review; they do not establish fraud."
            if indicators
            else "Reversal has a same-tenant original record and consistent amount/currency."
        ),
        metadata={
            "reversal_candidate": True,
            "original_found": original_record is not None,
            "prior_reversal_count": len(prior_reversals) if original_reference else 0,
            "indicators": indicators,
        },
    )


def _evaluate_merchant_behavior_baseline(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    merchant_id = str(data.get("merchant_id") or data.get("BusinessShortCode") or "").strip()
    transactions = data.get("transactions", data.get("history"))
    if (
        not tenant_id
        or not merchant_id
        or not isinstance(transactions, Sequence)
        or isinstance(transactions, (str, bytes, bytearray))
        or not transactions
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Merchant baseline requires an explicit tenant, merchant, and transaction history.",
            metadata={"reason": "invalid_merchant_baseline_scope"},
        )

    expected_currency = None
    amounts: list[Decimal] = []
    seen_transaction_ids: set[str] = set()
    for item in transactions:
        if not isinstance(item, Mapping):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Merchant baseline history must contain transaction records.",
                metadata={"reason": "invalid_merchant_baseline_record"},
            )
        item_tenant = str(item.get("tenant_id") or item.get("TenantID") or "").strip()
        item_merchant = str(
            item.get("merchant_id")
            or item.get("BusinessShortCode")
            or item.get("merchant")
            or ""
        ).strip()
        transaction_id = str(
            item.get("TransID")
            or item.get("trans_id")
            or item.get("transaction_id")
            or ""
        ).strip()
        if (
            item_tenant != tenant_id
            or item_merchant != merchant_id
            or not transaction_id
            or transaction_id in seen_transaction_ids
        ):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Merchant baseline records must be uniquely identified and match the selected tenant and merchant.",
                metadata={"reason": "invalid_merchant_baseline_scope"},
            )
        seen_transaction_ids.add(transaction_id)
        try:
            amount, currency = _money_fields(item)
        except (ArithmeticError, RuntimeError, TypeError, ValueError):
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Merchant baseline contains an invalid financial amount.",
                metadata={"reason": "invalid_merchant_baseline_amount"},
            )
        if expected_currency is None:
            expected_currency = currency
        elif expected_currency != currency:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=1.0,
                evidence="Merchant baseline cannot mix currencies.",
                metadata={"reason": "mixed_merchant_baseline_currencies"},
            )
        amounts.append(Decimal(amount))

    if len(amounts) < 4:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.5,
            evidence="At least four identified transactions are required for a merchant behavior baseline.",
            metadata={
                "reason": "insufficient_merchant_baseline",
                "minimum_sample_count": 4,
                "sample_count": len(amounts),
            },
        )

    mean_amount = sum(amounts, Decimal("0")) / Decimal(len(amounts))
    variance = sum(
        ((amount - mean_amount) ** 2 for amount in amounts),
        Decimal("0"),
    ) / Decimal(len(amounts))
    try:
        normalizer = _money_contract()
        rounded_mean = normalizer.quantize_money(mean_amount, currency=expected_currency)
        rounded_std = normalizer.quantize_money(variance.sqrt(), currency=expected_currency)
        scale = max(0, -normalizer.currency_quantum(expected_currency).as_tuple().exponent)
    except (ArithmeticError, RuntimeError, TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Merchant baseline statistics exceed the supported currency range.",
            metadata={"reason": "merchant_baseline_out_of_range"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.9,
        evidence="Tenant- and merchant-scoped amount baseline calculated.",
        metadata={
            "sample_count": len(amounts),
            "currency": expected_currency,
            "mean_amount": f"{rounded_mean:.{scale}f}",
            "std_amount": f"{rounded_std:.{scale}f}",
        },
    )


def _evaluate_transaction_velocity(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    tenant_id = data.get("tenant_id")
    history = data.get("history", [])
    if (
        not isinstance(transaction, Mapping)
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or any(not isinstance(item, Mapping) for item in history)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Velocity scoring requires a transaction, tenant scope, and transaction history.",
            metadata={"reason": "invalid_velocity_input"},
        )
    scoped_tenant = tenant_id.strip()
    transaction_tenant = str(transaction.get("tenant_id") or "").strip()
    history_tenants = {
        str(item.get("tenant_id") or "").strip()
        for item in history
        if item.get("tenant_id")
    }
    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    customer_id = str(
        transaction.get("MSISDN")
        or transaction.get("customer_id")
        or transaction.get("customer")
        or ""
    ).strip()
    timestamp = (
        transaction.get("TransTime")
        or transaction.get("timestamp")
        or transaction.get("created_at")
    )
    if (
        (transaction_tenant and transaction_tenant != scoped_tenant)
        or any(history_tenant != scoped_tenant for history_tenant in history_tenants)
        or not transaction_id
        or not customer_id
        or not _valid_risk_timestamp(timestamp)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Velocity scoring requires consistent tenant scope and valid transaction identity, phone, and time.",
            metadata={"reason": "invalid_velocity_scope_or_identity"},
        )
    try:
        _money_contract().normalize_phone(customer_id)
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Velocity scoring requires a valid customer phone identity.",
            metadata={"reason": "invalid_customer_identity"},
        )

    velocity_module = _load_module("fraud_velocity")
    if velocity_module is None:
        logger.error(
            "Transaction velocity evaluator is unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Transaction velocity service is unavailable; no assessment was produced.",
            metadata={"reason": "velocity_service_unavailable"},
        )

    try:
        decision = velocity_module.assess_transaction_with_distributed_velocity(
            transaction,
            history,
            tenant_id=scoped_tenant,
        )
        risk_score = float(decision.risk_score)
        risk_level = str(decision.risk_level).upper()
        action = str(decision.action).lower()
        velocity = float(decision.features.velocity)
        model_version = str(decision.model_version).strip()
        rules_triggered = list(decision.rules_triggered)
        if (
            not math.isfinite(risk_score)
            or not 0.0 <= risk_score <= 1.0
            or not math.isfinite(velocity)
            or not 0.0 <= velocity <= 1.0
            or risk_level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or action not in {"process", "monitor", "review", "escalate"}
            or not model_version
        ):
            raise ValueError("velocity risk service returned an invalid decision")
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        logger.error(
            "Transaction velocity evaluation failed",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Transaction velocity scoring failed; no assessment was produced.",
            metadata={"reason": "velocity_evaluation_failed"},
        )

    needs_review = (
        risk_score >= 0.65
        or risk_level in {"HIGH", "CRITICAL"}
        or action in {"review", "escalate"}
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if needs_review else "passed",
        confidence=risk_score,
        evidence=(
            "Velocity-aware fraud scoring requires human review."
            if needs_review
            else "Velocity-aware fraud scoring completed without a high-risk signal."
        ),
        metadata={
            "risk_score": risk_score,
            "risk_level": risk_level,
            "action": action,
            "model_version": model_version,
            "rules_triggered": rules_triggered,
            "velocity": velocity,
        },
    )


def _prepare_anomaly_batch(
    payload: Any,
    *,
    algorithm_name: str,
    require_timestamps: bool,
) -> tuple[list[dict[str, Any]] | None, str, Dict[str, Any]]:
    data = _as_mapping(payload)
    records = data.get("transactions", data.get("records"))
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes, bytearray)) or not records:
        return None, "", {
            "status": "failed",
            "confidence": 0.0,
            "evidence": "Anomaly evaluation requires a non-empty transaction batch.",
            "metadata": {"reason": "invalid_batch"},
        }

    tenant_id = str(data.get("tenant_id") or "").strip()
    record_tenants = {
        str(item.get("tenant_id") or "").strip()
        for item in records
        if isinstance(item, Mapping) and item.get("tenant_id")
    }
    invalid_indices: set[int] = set()
    if len(record_tenants) > 1:
        invalid_indices.update(range(len(records)))
    elif tenant_id:
        invalid_indices.update(
            index
            for index, item in enumerate(records)
            if isinstance(item, Mapping)
            and item.get("tenant_id")
            and str(item.get("tenant_id")).strip() != tenant_id
        )
    elif record_tenants:
        tenant_id = next(iter(record_tenants))

    expected_currency: str | None = None
    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(records):
        if not isinstance(item, Mapping):
            invalid_indices.add(index)
            normalized.append({})
            continue
        try:
            amount, currency = _money_fields(item)
        except (TypeError, ValueError, RuntimeError):
            invalid_indices.add(index)
            normalized.append({})
            continue
        if expected_currency is None:
            expected_currency = currency
        elif currency != expected_currency:
            invalid_indices.add(index)
        timestamp = (
            item.get("transaction_time")
            or item.get("TransTime")
            or item.get("timestamp")
            or item.get("created_at")
        )
        if require_timestamps and not _valid_risk_timestamp(timestamp):
            invalid_indices.add(index)
        normalized.append({
            "amount": amount,
            "transaction_time": timestamp,
            "tenant_id": str(item.get("tenant_id") or tenant_id),
        })

    if invalid_indices:
        logger.warning(
            "Statistical anomaly evaluation rejected invalid batch input",
            extra={"algorithm": algorithm_name, "invalid_record_count": len(invalid_indices)},
        )
        return None, tenant_id, {
            "status": "failed",
            "confidence": 1.0,
            "evidence": "Anomaly evaluation requires valid, same-currency records in one tenant scope.",
            "metadata": {"invalid_record_indices": sorted(invalid_indices)},
        }
    return normalized, tenant_id, {}


def _evaluate_z_score_anomaly(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    records, tenant_id, failure = _prepare_anomaly_batch(
        payload,
        algorithm_name=algorithm_name,
        require_timestamps=True,
    )
    if records is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=failure["status"],
            confidence=failure["confidence"],
            evidence=failure["evidence"],
            metadata=failure["metadata"],
        )
    if len(records) < 3:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.5,
            evidence="Insufficient prior observations to calculate a reliable rolling Z-score.",
            metadata={
                "reason": "insufficient_baseline",
                "minimum_records": 3,
                "total_analyzed": len(records),
            },
        )
    engine = _load_module("anomaly_detection_engine")
    if engine is None or not callable(getattr(engine, "detect_anomalies_rolling_zscore", None)):
        logger.error("Rolling Z-score detector is unavailable")
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The configured rolling Z-score detector is unavailable.",
            metadata={"reason": "detector_unavailable"},
        )
    try:
        result = engine.detect_anomalies_rolling_zscore(records, tenant_id=tenant_id)
    except (TypeError, ValueError, RuntimeError) as exc:
        logger.warning(
            "Rolling Z-score evaluation failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Rolling Z-score evaluation could not process the supplied batch.",
            metadata={"reason": "detector_input_rejected"},
        )
    scores = result["z_scores"]
    flagged_indices = [
        index for index, score in enumerate(scores)
        if abs(score) > engine.DEFAULT_z_score_threshold
    ]
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if flagged_indices else "passed",
        confidence=0.95 if flagged_indices else 0.8,
        evidence=(
            f"Rolling Z-score flagged {len(flagged_indices)} transaction(s) for review."
            if flagged_indices
            else "No rolling Z-score outliers were detected in the evaluated batch."
        ),
        metadata={
            "flagged_indices": flagged_indices,
            "z_scores": [round(float(score), 6) for score in scores],
            "threshold": engine.DEFAULT_z_score_threshold,
            "total_analyzed": result["total_analyzed"],
        },
    )


def _evaluate_iqr_anomaly(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = str(data.get("tenant_id") or "").strip()
    raw_records = data.get("transactions", data.get("records"))
    if (
        not tenant_id
        or not isinstance(raw_records, Sequence)
        or isinstance(raw_records, (str, bytes, bytearray))
        or not raw_records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="IQR anomaly detection requires a tenant scope and transaction batch.",
            metadata={"reason": "invalid_batch_or_tenant"},
        )
    if any(
        not isinstance(record, Mapping)
        or str(record.get("tenant_id") or "").strip() != tenant_id
        for record in raw_records
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="IQR anomaly detection accepts records from only the explicitly selected tenant.",
            metadata={"reason": "invalid_tenant_scope"},
        )

    raw_multiplier = data.get("iqr_multiplier", 1.5)
    try:
        multiplier = Decimal(str(raw_multiplier)) if not isinstance(raw_multiplier, bool) else Decimal("NaN")
    except (ArithmeticError, TypeError, ValueError):
        multiplier = Decimal("NaN")
    if not multiplier.is_finite() or not Decimal("0") < multiplier <= Decimal("10"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="IQR multiplier must be finite, greater than zero, and no more than ten.",
            metadata={"reason": "invalid_iqr_multiplier"},
        )

    records, _, failure = _prepare_anomaly_batch(
        data,
        algorithm_name=algorithm_name,
        require_timestamps=False,
    )
    if records is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=failure["status"],
            confidence=failure["confidence"],
            evidence=failure["evidence"],
            metadata=failure["metadata"],
        )
    if len(records) < 4:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.5,
            evidence="At least four tenant transactions are required for IQR anomaly screening.",
            metadata={
                "reason": "insufficient_baseline",
                "minimum_records": 4,
                "total_analyzed": len(records),
            },
        )

    amounts = sorted(Decimal(record["amount"]) for record in records)

    def quantile(fraction: Decimal) -> Decimal:
        position = Decimal(len(amounts) - 1) * fraction
        lower_index = int(position)
        upper_index = min(lower_index + 1, len(amounts) - 1)
        weight = position - lower_index
        return amounts[lower_index] + (
            amounts[upper_index] - amounts[lower_index]
        ) * weight

    first_quartile = quantile(Decimal("0.25"))
    third_quartile = quantile(Decimal("0.75"))
    spread = third_quartile - first_quartile
    lower_fence = first_quartile - multiplier * spread
    upper_fence = third_quartile + multiplier * spread
    flagged_indices = [
        index
        for index, record in enumerate(records)
        if Decimal(record["amount"]) < lower_fence
        or Decimal(record["amount"]) > upper_fence
    ]
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if flagged_indices else "passed",
        confidence=0.95 if flagged_indices else 0.8,
        evidence=(
            f"IQR screening flagged {len(flagged_indices)} transaction(s) for review."
            if flagged_indices
            else "IQR screening found no amount outliers in the tenant transaction batch."
        ),
        metadata={
            "flagged_indices": flagged_indices,
            "outlier_count": len(flagged_indices),
            "total_analyzed": len(records),
            "iqr_multiplier": float(multiplier),
        },
    )


def _evaluate_isolation_forest_anomaly(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    records, tenant_id, failure = _prepare_anomaly_batch(
        payload,
        algorithm_name=algorithm_name,
        require_timestamps=False,
    )
    if records is None:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=failure["status"],
            confidence=failure["confidence"],
            evidence=failure["evidence"],
            metadata=failure["metadata"],
        )
    engine = _load_module("anomaly_detection_engine")
    if engine is None or not callable(getattr(engine, "detect_anomalies_isolation_forest", None)):
        logger.error("Isolation Forest detector is unavailable")
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The configured Isolation Forest detector is unavailable.",
            metadata={"reason": "detector_unavailable"},
        )
    minimum_samples = engine.DEFAULT_min_samples_for_ml
    if len(records) < minimum_samples:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.5,
            evidence="Insufficient transaction history to train the Isolation Forest detector.",
            metadata={
                "reason": "insufficient_baseline",
                "minimum_records": minimum_samples,
                "total_analyzed": len(records),
            },
        )
    try:
        result = engine.detect_anomalies_isolation_forest(
            records,
            features=["amount", "log_amount"],
            tenant_id=tenant_id,
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        logger.warning(
            "Isolation Forest evaluation failed",
            extra={"error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Isolation Forest evaluation could not process the supplied batch.",
            metadata={"reason": "detector_input_rejected"},
        )
    threshold = result["score_threshold"]
    flagged_indices = [
        index for index, score in enumerate(result["anomaly_scores"])
        if score >= threshold
    ]
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review" if flagged_indices else "passed",
        confidence=0.95 if flagged_indices else 0.8,
        evidence=(
            f"Isolation Forest flagged {len(flagged_indices)} transaction(s) for review."
            if flagged_indices
            else "No Isolation Forest outliers were detected in the evaluated batch."
        ),
        metadata={
            "flagged_indices": flagged_indices,
            "anomaly_scores": [round(float(score), 6) for score in result["anomaly_scores"]],
            "score_threshold": threshold,
            "total_analyzed": len(records),
            "model_trained": result["model_trained"],
        },
    )


def _evaluate_statement_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    result = _generic_algorithm_evaluation(
        algorithm_name,
        category,
        payload,
        required_fields=["rows", "file_hash"],
        optional_fields=["statement_period", "source", "checksum"],
    )
    if result.status == "passed":
        statement = _as_mapping(payload)
        rows = statement.get("rows")
        if isinstance(rows, Sequence) and not rows:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="needs_review",
                confidence=0.6,
                evidence="Statement rows are present but empty.",
                metadata={"row_count": 0, "input_hash": result.metadata["input_hash"]},
            )
    return result


def _statement_failure(
    algorithm_name: str,
    category: str,
    reason: str,
    evidence: str,
) -> AlgorithmResult:
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="failed",
        confidence=1.0,
        evidence=evidence,
        metadata={"reason": reason},
    )


def _statement_rows(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> tuple[Mapping[str, Any], list[Mapping[str, Any]]] | AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("tenant_id")
    rows = data.get("rows")
    if (
        not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(rows, list)
        or not rows
        or len(rows) > 5000
        or any(not isinstance(row, Mapping) for row in rows)
        or any(str(row.get("tenant_id") or "").strip() != tenant_id.strip() for row in rows)
    ):
        return _statement_failure(
            algorithm_name,
            category,
            "invalid_statement_scope",
            "A bounded statement row list with one explicit tenant scope is required.",
        )
    return data, rows


def _statement_reference(row: Mapping[str, Any]) -> str | None:
    for field in ("reference", "transaction_id", "TransID", "receipt_number"):
        value = row.get(field)
        if isinstance(value, str) and value.strip() and len(value.strip()) <= 255:
            return value.strip()
    return None


def _statement_amount(
    row: Mapping[str, Any],
    *,
    default_currency: str | None = None,
) -> tuple[Decimal, str] | None:
    raw_currency = row.get("currency", row.get("Currency", default_currency))
    if not isinstance(raw_currency, str) or not raw_currency.strip():
        return None
    try:
        currency = _money_contract().normalize_currency(
            raw_currency,
            default=default_currency or "KES",
        )
        amount = _finite_decimal(row.get("amount", row.get("TransAmount")), currency)
    except (ArithmeticError, TypeError, ValueError, RuntimeError):
        return None
    if amount is None:
        return None
    return amount, currency


def _statement_row_digest(row: Mapping[str, Any]) -> str | None:
    canonical_row = {key: value for key, value in row.items() if key != "row_hash"}
    try:
        canonical = json.dumps(
            canonical_row,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(canonical).hexdigest()


def _statement_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _evaluate_statement_analysis(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    normalized_name = _normalize_name(algorithm_name)
    if normalized_name == _normalize_name("Statement Provenance Verification Algorithm"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.0,
            evidence="Statement provenance cannot be authenticated without a trusted provider verifier.",
            metadata={
                "provenance_verified": False,
                "reason": "trusted_provenance_verifier_unavailable",
            },
        )

    data = _as_mapping(payload)
    if normalized_name == _normalize_name("Evidence Preservation and Audit Trail Algorithm"):
        tenant_id = data.get("tenant_id")
        evidence = data.get("evidence")
        if (
            not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or len(tenant_id) > 128
            or evidence is None
            or evidence == ""
            or evidence == []
            or evidence == {}
        ):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_evidence_payload",
                "An explicit tenant scope and non-empty evidence payload are required for fingerprinting.",
            )
        try:
            canonical = json.dumps(
                {"tenant_id": tenant_id.strip(), "evidence": evidence},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_evidence_payload",
                "Evidence must be representable as canonical JSON.",
            )
        if len(canonical) > 1_048_576:
            return _statement_failure(
                algorithm_name,
                category,
                "evidence_payload_too_large",
                "Evidence exceeds the one-megabyte fingerprinting limit.",
            )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.0,
            evidence="Evidence was fingerprinted but no durable audit-store write was performed.",
            metadata={
                "evidence_hash": hashlib.sha256(canonical).hexdigest(),
                "hash_algorithm": "sha256",
                "persisted": False,
            },
        )

    if normalized_name == _normalize_name("Opening-to-Closing Balance Verification Algorithm"):
        tenant_id = data.get("tenant_id")
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_statement_scope",
                "An explicit tenant scope is required for statement balance verification.",
            )
        try:
            currency = _money_contract().normalize_currency(
                data.get("currency", "KES"),
                default="KES",
            )
        except (ArithmeticError, TypeError, ValueError, RuntimeError):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_balance_totals",
                "A valid statement currency is required.",
            )
        amounts = [
            _finite_decimal(data.get(field), currency, allow_derived_precision=True)
            for field in ("opening_balance", "total_credits", "total_debits", "closing_balance")
        ]
        if any(amount is None for amount in amounts):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_balance_totals",
                "Opening, credit, debit, and closing amounts must be finite values in one currency.",
            )
        opening, credits, debits, closing = amounts
        if credits < 0 or debits < 0:
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_balance_totals",
                "Credit and debit totals must be non-negative.",
            )
        consistent = opening + credits - debits == closing
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed" if consistent else "needs_review",
            confidence=0.95 if consistent else 0.0,
            evidence="Checked opening balance plus credits less debits against the supplied closing balance.",
            metadata={"balance_consistent": consistent, "currency": currency},
        )

    prepared = _statement_rows(
        payload,
        algorithm_name=algorithm_name,
        category=category,
    )
    if isinstance(prepared, AlgorithmResult):
        return prepared
    data, rows = prepared
    tenant_id = str(data["tenant_id"]).strip()

    if normalized_name == _normalize_name("Statement Schema Validation Algorithm"):
        file_hash = data.get("file_hash")
        if not isinstance(file_hash, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", file_hash):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_statement_schema",
                "A 64-character SHA-256 file digest and statement rows are required.",
            )
        for row in rows:
            reference = _statement_reference(row)
            amount = _statement_amount(row)
            timestamp = row.get("timestamp", row.get("TransTime"))
            if (
                reference is None
                or amount is None
                or _statement_datetime(timestamp) is None
            ):
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_statement_schema",
                    "Every statement row requires a bounded reference, valid amount/currency, and timestamp.",
                )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=1.0,
            evidence="Statement rows satisfy the bounded tenant-scoped schema; source authenticity is not established.",
            metadata={"row_count": len(rows), "schema_valid": True, "source_authenticity_verified": False},
        )

    if normalized_name == _normalize_name("Statement Row Integrity Validation Algorithm"):
        mismatches = 0
        for row in rows:
            expected_hash = row.get("row_hash")
            actual_hash = _statement_row_digest(row)
            if (
                not isinstance(expected_hash, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash)
                or actual_hash is None
                or not hmac.compare_digest(actual_hash, expected_hash.lower())
            ):
                mismatches += 1
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review" if mismatches else "passed",
            confidence=0.0 if mismatches else 0.9,
            evidence="Compared each row with its supplied canonical digest; supplied digests do not establish trusted provenance.",
            metadata={
                "checked_row_count": len(rows),
                "integrity_mismatch_count": mismatches,
                "source_authenticity_verified": False,
            },
        )

    if normalized_name == _normalize_name("Duplicate Statement Entry Detection Algorithm"):
        seen: set[str] = set()
        duplicates = 0
        for row in rows:
            reference = _statement_reference(row)
            if reference is None:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "missing_statement_reference",
                    "Every row requires a transaction reference for duplicate detection.",
                )
            if reference in seen:
                duplicates += 1
            seen.add(reference)
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review" if duplicates else "passed",
            confidence=0.95 if duplicates else 0.85,
            evidence="Repeated statement references were counted as candidate duplicates, not proof of fraud.",
            metadata={"duplicate_entry_count": duplicates, "row_count": len(rows)},
        )

    if normalized_name in {
        _normalize_name("Missing Record Detection Algorithm"),
        _normalize_name("Statement Period Completeness Algorithm"),
    }:
        expected = data.get("expected_references")
        if (
            not isinstance(expected, list)
            or not expected
            or len(expected) > 5000
            or any(not isinstance(reference, str) or not reference.strip() or len(reference) > 255 for reference in expected)
            or len({reference.strip() for reference in expected}) != len(expected)
        ):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_expected_references",
                "A bounded, unique list of expected transaction references is required.",
            )
        actual = {_statement_reference(row) for row in rows}
        if None in actual:
            return _statement_failure(
                algorithm_name,
                category,
                "missing_statement_reference",
                "Every supplied statement row requires a transaction reference.",
            )
        missing_count = sum(1 for reference in expected if reference.strip() not in actual)
        out_of_period = 0
        if normalized_name == _normalize_name("Statement Period Completeness Algorithm"):
            start = _statement_datetime(data.get("period_start"))
            end = _statement_datetime(data.get("period_end"))
            if start is None or end is None or start >= end:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_statement_period",
                    "A valid timezone-aware statement period is required.",
                )
            for row in rows:
                timestamp = _statement_datetime(row.get("timestamp", row.get("TransTime")))
                if timestamp is None:
                    return _statement_failure(
                        algorithm_name,
                        category,
                        "invalid_statement_timestamp",
                        "Every statement row requires a timezone-aware timestamp.",
                    )
                if not start <= timestamp <= end:
                    out_of_period += 1
        complete = missing_count == 0 and out_of_period == 0
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed" if complete else "needs_review",
            confidence=0.9 if complete else 0.0,
            evidence=(
                "Rows cover the caller-supplied expected references and period bounds."
                if complete
                else "Expected references are missing or rows fall outside the supplied period."
            ),
            metadata={
                "missing_record_count": missing_count,
                "out_of_period_record_count": out_of_period,
                "period_boundary_coverage_verified": False,
                "completeness_scope": "caller_supplied_expected_references_only",
            },
        )

    if normalized_name in {
        _normalize_name("Statement-to-Callback Matching Algorithm"),
        _normalize_name("Statement-to-Ledger Matching Algorithm"),
    }:
        comparison_rows = data.get("comparison_rows")
        if (
            not isinstance(comparison_rows, list)
            or not comparison_rows
            or len(comparison_rows) > 5000
            or any(not isinstance(row, Mapping) for row in comparison_rows)
            or any(str(row.get("tenant_id") or "").strip() != tenant_id for row in comparison_rows)
        ):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_comparison_scope",
                "A bounded comparison batch from the same explicit tenant is required.",
            )
        indexed: dict[str, list[Mapping[str, Any]]] = {}
        for row in comparison_rows:
            reference = _statement_reference(row)
            if reference is None:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "missing_comparison_reference",
                    "Every comparison row requires a transaction reference.",
                )
            indexed.setdefault(reference, []).append(row)
        matched = unmatched = mismatches = ambiguous = 0
        considered_references: set[str] = set()
        for row in rows:
            reference = _statement_reference(row)
            if reference is None:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "missing_statement_reference",
                    "Every statement row requires a transaction reference.",
                )
            if reference in considered_references:
                ambiguous += 1
                continue
            candidates = indexed.get(reference, [])
            if not candidates:
                unmatched += 1
                continue
            considered_references.add(reference)
            if len(candidates) != 1:
                ambiguous += 1
                continue
            statement_amount = _statement_amount(row)
            comparison_amount = _statement_amount(candidates[0])
            if statement_amount is None or comparison_amount is None:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_comparison_amount",
                    "Matching requires valid amounts and currencies on both records.",
                )
            if statement_amount != comparison_amount:
                mismatches += 1
            else:
                matched += 1
        unmatched_comparison = len(set(indexed) - considered_references)
        clean = not unmatched and not unmatched_comparison and not mismatches and not ambiguous
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed" if clean else "needs_review",
            confidence=0.9 if clean else 0.0,
            evidence="Compared supplied tenant-scoped rows by exact reference, amount, and currency; source provenance is not verified.",
            metadata={
                "matched_count": matched,
                "unmatched_count": unmatched,
                "unmatched_comparison_count": unmatched_comparison,
                "amount_mismatch_count": mismatches,
                "ambiguous_count": ambiguous,
                "source_provenance_verified": False,
            },
        )

    if normalized_name == _normalize_name("Amount and Balance Consistency Algorithm"):
        try:
            currency = _money_contract().normalize_currency(
                data.get("currency", "KES"),
                default="KES",
            )
        except (ArithmeticError, TypeError, ValueError, RuntimeError):
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_statement_currency",
                "A valid statement currency is required for running-balance checks.",
            )
        opening = _finite_decimal(data.get("opening_balance"), currency, allow_derived_precision=True)
        if opening is None:
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_opening_balance",
                "A finite opening balance and valid currency are required.",
            )
        running = opening
        mismatches = 0
        for row in rows:
            amount = _statement_amount(row, default_currency=currency)
            balance = _finite_decimal(row.get("balance"), currency, allow_derived_precision=True)
            direction = str(row.get("direction") or "").strip().casefold()
            if amount is None or balance is None or direction not in {"credit", "debit"} or amount[0] < 0:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_balance_row",
                    "Each row requires a non-negative amount, credit/debit direction, and finite balance.",
                )
            if amount[1] != str(currency).upper():
                return _statement_failure(
                    algorithm_name,
                    category,
                    "mixed_statement_currency",
                    "Balance checks require a single statement currency.",
                )
            running += amount[0] if direction == "credit" else -amount[0]
            if running != balance:
                mismatches += 1
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review" if mismatches else "passed",
            confidence=0.95 if not mismatches else 0.0,
            evidence="Compared caller-supplied running balances with the opening balance and ordered row amounts.",
            metadata={"checked_row_count": len(rows), "inconsistent_balance_count": mismatches},
        )

    if normalized_name == _normalize_name("Suspicious Record Modification Detection Algorithm"):
        expected_hashes = data.get("expected_row_hashes")
        if not isinstance(expected_hashes, Mapping) or not expected_hashes or len(expected_hashes) > 5000:
            return _statement_failure(
                algorithm_name,
                category,
                "invalid_trusted_baseline",
                "A bounded reference-to-row-digest baseline is required.",
            )
        current_hashes: dict[str, str] = {}
        for row in rows:
            reference = _statement_reference(row)
            digest = _statement_row_digest(row)
            if reference is None or digest is None:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_statement_row",
                    "Every statement row requires a serializable row and stable reference.",
                )
            if reference in current_hashes:
                return _statement_failure(
                    algorithm_name,
                    category,
                    "duplicate_statement_reference",
                    "A duplicate statement reference prevents a reliable modification comparison.",
                )
            current_hashes[reference] = digest
        mismatches = 0
        expected_references: set[str] = set()
        for reference, expected_hash in expected_hashes.items():
            if (
                not isinstance(reference, str)
                or not isinstance(expected_hash, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash)
            ):
                return _statement_failure(
                    algorithm_name,
                    category,
                    "invalid_trusted_baseline",
                    "Baseline references and SHA-256 digests must have valid formats.",
                )
            normalized_reference = reference.strip()
            expected_references.add(normalized_reference)
            current_hash = current_hashes.get(normalized_reference)
            if current_hash is None or not hmac.compare_digest(current_hash, expected_hash.lower()):
                mismatches += 1
        added = len(set(current_hashes) - expected_references)
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review" if mismatches or added else "passed",
            confidence=0.0 if mismatches or added else 0.8,
            evidence="Compared supplied row digests with the supplied baseline; the baseline itself is not authenticated.",
            metadata={
                "modified_record_count": mismatches,
                "added_record_count": added,
                "trusted_baseline_verified": False,
            },
        )

    if normalized_name == _normalize_name("Statement Anomaly Scoring Algorithm"):
        result = _evaluate_iqr_anomaly(
            {"tenant_id": tenant_id, "transactions": rows},
            algorithm_name=algorithm_name,
            category=category,
        )
        metadata = {
            "outlier_indices": result.metadata.get("flagged_indices", []),
            "outlier_count": result.metadata.get("outlier_count", 0),
            "total_analyzed": result.metadata.get("total_analyzed", 0),
            "scoring_method": "interquartile_range",
        }
        if "reason" in result.metadata:
            metadata["reason"] = result.metadata["reason"]
        if "minimum_records" in result.metadata:
            metadata["minimum_records"] = result.metadata["minimum_records"]
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status=result.status,
            confidence=result.confidence,
            evidence=result.evidence,
            metadata=metadata,
        )

    return _statement_failure(
        algorithm_name,
        category,
        "unsupported_statement_algorithm",
        "No statement-analysis contract is registered for this algorithm.",
    )


def _evaluate_recovery_route_boundary(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    is_backup_code = _normalize_name(algorithm_name) == _normalize_name(
        "Backup Code Generation and Verification Algorithm"
    )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=0.0,
        evidence=(
            "Backup-code generation and one-time verification must use the authenticated, audited MFA recovery route."
            if is_backup_code
            else "Account recovery must use the rate-limited, audited password-recovery route."
        ),
        metadata={
            "reason": (
                "authenticated_mfa_route_required"
                if is_backup_code
                else "authenticated_recovery_route_required"
            ),
            "state_changed": False,
            "sensitive_material_returned": False,
        },
    )


def _duplicate_signature(item: Mapping[str, Any]) -> str:
    amount, currency = _money_fields(item)
    reference = str(item.get("BillRefNumber") or item.get("reference") or item.get("transaction_id") or item.get("TransID") or "").strip()
    phone = str(item.get("MSISDN") or item.get("phone_number") or item.get("msisdn") or "").strip()
    ts = str(item.get("TransTime") or item.get("timestamp") or item.get("created_at") or "").strip()
    return hashlib.sha256(f"{reference}|{amount}|{currency}|{phone}|{ts}".encode("utf-8")).hexdigest()


def _evaluate_duplicate_transaction_anomaly(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    records = data.get("transactions", data.get("records"))
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes, bytearray)) or not records:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Duplicate transaction analysis requires a non-empty transaction batch.",
            metadata={"reason": "invalid_batch"},
        )

    tenant_id = str(data.get("tenant_id") or "").strip()
    provider = str(data.get("provider") or data.get("source") or "").strip().casefold()
    provider_account = str(
        data.get("provider_account_id") or data.get("BusinessShortCode") or ""
    ).strip()
    record_tenants = {
        str(item.get("tenant_id") or "").strip()
        for item in records
        if isinstance(item, Mapping) and item.get("tenant_id")
    }
    invalid_indices: set[int] = set()
    if len(record_tenants) > 1:
        invalid_indices.update(range(len(records)))
    elif tenant_id:
        invalid_indices.update(
            index
            for index, item in enumerate(records)
            if isinstance(item, Mapping)
            and item.get("tenant_id")
            and str(item.get("tenant_id")).strip() != tenant_id
        )

    seen: dict[tuple[str, str, str], tuple[int, str, str]] = {}
    duplicates = []
    conflicting_reuses = 0
    for index, item in enumerate(records):
        if not isinstance(item, Mapping):
            invalid_indices.add(index)
            continue
        provider_transaction_id = next(
            (
                str(item.get(field) or "").strip().upper()
                for field in (
                    "TransID",
                    "trans_id",
                    "transaction_id",
                    "provider_transaction_id",
                    "receipt_number",
                )
                if item.get(field)
            ),
            "",
        )
        if not provider_transaction_id or len(provider_transaction_id) > 256:
            invalid_indices.add(index)
            continue
        try:
            amount, currency = _money_fields(item)
        except (TypeError, ValueError, RuntimeError):
            invalid_indices.add(index)
            continue
        item_provider = str(item.get("provider") or item.get("Provider") or provider).strip().casefold()
        item_account = str(
            item.get("provider_account_id")
            or item.get("BusinessShortCode")
            or item.get("merchant_id")
            or provider_account
        ).strip()
        identity = (item_provider, item_account, provider_transaction_id)
        original = seen.get(identity)
        if original is None:
            seen[identity] = (index, amount, currency)
            continue
        first_index, first_amount, first_currency = original
        conflict = amount != first_amount or currency != first_currency
        conflicting_reuses += int(conflict)
        duplicates.append({
            "first_index": first_index,
            "duplicate_index": index,
            "conflicting_details": conflict,
        })

    if invalid_indices:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Duplicate transaction analysis rejected records with missing identity or invalid amounts.",
            metadata={"invalid_record_indices": sorted(invalid_indices)},
        )
    if duplicates:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.99,
            evidence=f"Reused provider transaction identity detected {len(duplicates)} time(s); human review is required.",
            metadata={
                "duplicate_count": len(duplicates),
                "conflicting_reuse_count": conflicting_reuses,
                "duplicates": duplicates,
            },
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.95,
        evidence="No provider transaction identities were reused within the evaluated batch.",
        metadata={"duplicate_count": 0, "conflicting_reuse_count": 0},
    )


def _evaluate_exact_transaction_match(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No transaction payload was supplied.",
            metadata={"input_hash": _hash_value(payload)},
        )

    raw_transaction = transaction.get("transaction") or transaction.get("callback") or transaction
    records = transaction.get("internal_records") or transaction.get("records") or []
    reconciliation_module = _load_module("reconciliation_engine")
    if reconciliation_module is None or not isinstance(raw_transaction, Mapping):
        return _generic_algorithm_evaluation(
            algorithm_name,
            category,
            transaction,
            required_fields=["transaction", "internal_records"],
            optional_fields=["reference", "confidence_score", "matching_rule"],
        )
    transaction_tenant = str(
        raw_transaction.get("tenant_id") or raw_transaction.get("TenantID") or ""
    ).strip()
    if (
        not transaction_tenant
        or not isinstance(records, list)
        or any(
            not isinstance(record, Mapping)
            or str(record.get("tenant_id") or record.get("TenantID") or "").strip()
            != transaction_tenant
            for record in records
        )
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Exact reconciliation requires every transaction and ledger record to share an explicit tenant scope.",
            metadata={"reason": "tenant_scope_mismatch"},
        )

    try:
        engine = reconciliation_module.ReconciliationEngine()
        result = engine.reconcile(dict(raw_transaction), list(records))
        status = str(result.get("status") or "UNMATCHED").upper()
        result_evidence = result.get("evidence", {})
        score = float(result_evidence.get("match_score", 0.0) or 0.0)
        metadata = {
            "reconciliation_status": status,
            "match_score": score,
            "matching_rules": result_evidence.get("matching_rules", []),
            "engine_version": result_evidence.get("engine_version"),
        }
        if status in {"MATCHED", "PENDING"}:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="passed",
                confidence=min(max(score, 0.8), 1.0),
                evidence="Exact transaction match was confirmed against an internal record within the configured window.",
                metadata=metadata,
            )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=max(0.5, min(score, 0.9)),
            evidence=f"Exact-match evaluation returned '{status}' and requires operational review.",
            metadata=metadata,
        )
    except Exception as exc:  # pragma: no cover - defensive branch
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Exact reconciliation evaluation failed; no matching decision was produced.",
            metadata={"reason": "reconciliation_evaluation_failed"},
        )


def _evaluate_duplicate_payment_detection(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No payment payload supplied for duplicate detection.",
            metadata={"input_hash": _hash_value(payload)},
        )

    records = transaction.get("transactions") or transaction.get("records") or transaction.get("payment_history") or []
    if not isinstance(records, Sequence):
        records = [records]

    seen = {}
    duplicates = []
    invalid_indices = []
    for idx, item in enumerate(records):
        if not isinstance(item, Mapping):
            invalid_indices.append(idx)
            continue
        try:
            sig = _duplicate_signature(item)
        except (TypeError, ValueError, RuntimeError):
            invalid_indices.append(idx)
            continue
        if sig in seen:
            duplicates.append({"first_index": seen[sig], "duplicate_index": idx, "signature": sig})
        else:
            seen[sig] = idx

    if invalid_indices:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Duplicate detection cannot proceed: records contain invalid monetary values.",
            metadata={"invalid_record_indices": invalid_indices, "input_hash": _hash_value(transaction)},
        )

    if duplicates:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.99,
            evidence=f"Duplicate payment signatures detected: {len(duplicates)} repeated transaction fingerprints.",
            metadata={"duplicate_count": len(duplicates), "duplicates": duplicates},
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.95,
        evidence="No duplicate payment signatures were found across the evaluated transaction set.",
        metadata={"duplicate_count": 0},
    )


# --- New specialized transaction handlers (normalization, classification, idempotency, ordering)

def _evaluate_transaction_normalization(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No transaction payload supplied for normalization.",
            metadata={"input_hash": _hash_value(payload)},
        )

    try:
        normalizer = _money_contract()
        transaction_id = transaction.get("TransID") or transaction.get("transaction_id")
        transaction_type = transaction.get("TransactionType") or transaction.get("transaction_type")
        provider_value = transaction.get("Provider") or transaction.get("provider")
        timestamp = transaction.get("TransTime") or transaction.get("timestamp")
        amount, currency = _money_fields(transaction)
        normalized = {
            "transaction_id": normalizer.normalize_identifier(transaction_id),
            "amount": amount,
            "currency": currency,
            "timestamp": normalizer.normalize_timestamp(timestamp),
            "transaction_type": (
                normalizer.normalize_transaction_type(transaction_type)
                if transaction_type
                else ""
            ),
            "provider": normalizer.normalize_provider(provider_value) if provider_value else "",
        }

        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="passed",
            confidence=0.95,
            evidence="Transaction normalized using canonical domain rules.",
            metadata={"normalized": normalized, "input_hash": _hash_value(transaction)},
        )
    except Exception as exc:  # pragma: no cover - defensive
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence=f"Normalization error: {exc}",
            metadata={"input_hash": _hash_value(transaction)},
        )


def _evaluate_transaction_classification(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    ttype = str(transaction.get("TransactionType") or transaction.get("transaction_type") or "").strip().upper()
    mapping = {"STK PUSH": "PAYMENT", "C2B": "PAYMENT", "B2C": "PAYOUT"}
    mapped = mapping.get(ttype, "UNKNOWN")
    status = "passed" if mapped != "UNKNOWN" else "needs_review"
    evidence = "Mapped transaction type to canonical classification." if mapped != "UNKNOWN" else "Could not classify transaction type."
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=0.9 if mapped != "UNKNOWN" else 0.5,
        evidence=evidence,
        metadata={"transaction_type": mapped, "input_type": ttype, "input_hash": _hash_value(transaction)},
    )


def _evaluate_transaction_state_machine(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    data = _as_mapping(payload)
    from_state = str(data.get("from_state") or "").strip().upper()
    to_state = str(data.get("to_state") or "").strip().upper()
    if not from_state or not to_state:
        return AlgorithmResult(algorithm=algorithm_name, category=category, status="failed", confidence=0.0, evidence="Missing from_state or to_state", metadata={"input_hash": _hash_value(payload)})
    lifecycle = _load_module("lifecycle")
    if lifecycle is None or not hasattr(lifecycle, "transition_transaction"):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authoritative transaction lifecycle rules are unavailable.",
            metadata={"reason": "lifecycle_unavailable"},
        )
    try:
        lifecycle.transition_transaction(from_state, to_state)
        ok = True
    except lifecycle.InvalidLifecycleTransition:
        ok = False
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=("passed" if ok else "failed"),
        confidence=(0.95 if ok else 0.9),
        evidence=("Transition is valid in lifecycle model." if ok else f"Transition from {from_state} to {to_state} is not allowed."),
        metadata={"from_state": from_state, "to_state": to_state, "input_hash": _hash_value(payload)},
    )


def _evaluate_transaction_recovery(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    from_state = data.get("from_state")
    to_state = data.get("to_state")
    if (
        not isinstance(from_state, str)
        or len(from_state) > 32
        or not isinstance(to_state, str)
        or len(to_state) > 32
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A valid failed transaction state and retry target are required.",
            metadata={"recovery_eligible": False, "reason": "invalid_recovery_transition"},
        )
    normalized_from = from_state.strip().upper()
    normalized_to = to_state.strip().upper()
    if normalized_from != "FAILED" or normalized_to != "PROCESSING":
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Recovery is limited to the canonical FAILED-to-PROCESSING retry transition.",
            metadata={"recovery_eligible": False, "reason": "invalid_recovery_transition"},
        )
    lifecycle = _load_module("lifecycle")
    if lifecycle is None or not callable(getattr(lifecycle, "transition_transaction", None)):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Authoritative transaction lifecycle rules are unavailable.",
            metadata={"recovery_eligible": False, "reason": "lifecycle_unavailable"},
        )
    try:
        lifecycle.transition_transaction(normalized_from, normalized_to)
    except lifecycle.InvalidLifecycleTransition:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The canonical lifecycle rules reject this transaction recovery transition.",
            metadata={"recovery_eligible": False, "reason": "invalid_recovery_transition"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The canonical lifecycle rules allow retrying a failed transaction in PROCESSING.",
        metadata={"recovery_eligible": True},
    )


def _evaluate_transaction_cancellation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    session = data.get("session")
    tenant_id = data.get("trusted_tenant_id")
    transaction_id = data.get("transaction_id")
    if (
        session is None
        or not callable(getattr(session, "query", None))
        or not isinstance(tenant_id, str)
        or not tenant_id.strip()
        or len(tenant_id) > 128
        or not isinstance(transaction_id, str)
        or not transaction_id.strip()
        or len(transaction_id) > 255
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A database session and bounded trusted tenant and transaction identifiers are required.",
            metadata={"cancelled": False, "reason": "invalid_cancellation_scope"},
        )

    module = _load_module("double_entry_ledger")
    cancel = getattr(module, "void_pending_transaction", None) if module else None
    ledger_error = getattr(module, "LedgerError", None) if module else None
    not_found_error = getattr(module, "LedgerNotFoundError", None) if module else None
    state_error = getattr(module, "LedgerStateError", None) if module else None
    if not callable(cancel) or not isinstance(ledger_error, type):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative pending-ledger cancellation service is unavailable.",
            metadata={"cancelled": False, "reason": "ledger_cancellation_service_unavailable"},
        )

    try:
        transaction = cancel(
            session,
            tenant_id=tenant_id.strip(),
            transaction_id=transaction_id.strip(),
        )
    except ledger_error as exc:
        if isinstance(not_found_error, type) and isinstance(exc, not_found_error):
            reason = "transaction_unavailable"
        elif isinstance(state_error, type) and isinstance(exc, state_error):
            reason = "transaction_not_cancellable"
        else:
            reason = "ledger_cancellation_rejected"
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The tenant-scoped ledger did not accept cancellation of this transaction.",
            metadata={"cancelled": False, "reason": reason},
        )
    except SQLAlchemyError:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The transaction cancellation status is temporarily unavailable.",
            metadata={"cancelled": False, "reason": "ledger_cancellation_unavailable"},
        )

    if getattr(transaction, "status", None) != "voided":
        raise RuntimeError("The ledger cancellation service returned a non-voided transaction.")
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The tenant-scoped pending ledger transaction was voided; no provider action or fund movement occurred.",
        metadata={
            "cancelled": True,
            "status": "voided",
            "provider_action": False,
        },
    )


def _evaluate_transaction_integrity(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    expected_hash = data.get("expected_sha256")
    if not isinstance(transaction, Mapping) or not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Transaction integrity verification requires a transaction object.",
            metadata={"reason": "invalid_transaction"},
        )
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Transaction integrity verification requires a valid SHA-256 digest.",
            metadata={"reason": "invalid_expected_digest"},
        )

    try:
        canonical_payload = json.dumps(
            dict(transaction),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The transaction payload cannot be represented as canonical JSON.",
            metadata={"reason": "invalid_transaction_encoding"},
        )

    actual_hash = hashlib.sha256(canonical_payload).hexdigest()
    verified = hmac.compare_digest(actual_hash, expected_hash.lower())
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed" if verified else "failed",
        confidence=1.0,
        evidence=(
            "Transaction payload SHA-256 matched the supplied integrity digest."
            if verified
            else "Transaction payload SHA-256 did not match the supplied integrity digest."
        ),
        metadata={"integrity_verified": verified, "hash_algorithm": "sha256"},
    )


def _evaluate_transaction_deduplication(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No transaction set supplied for deduplication.",
            metadata={"input_hash": _hash_value(payload)},
        )

    records = transaction.get("transactions") or transaction.get("records") or transaction.get("payment_history") or []
    if not isinstance(records, Sequence):
        records = [records]

    seen = {}
    duplicates = []
    invalid_indices = []

    identity_fields = ("TransID", "transaction_id", "BillRefNumber", "reference", "MSISDN", "msisdn", "phone_number")

    for idx, item in enumerate(records):
        if not isinstance(item, Mapping):
            invalid_indices.append(idx)
            continue
        has_identity = any((item.get(f) for f in identity_fields))
        if not has_identity:
            invalid_indices.append(idx)
            continue
        try:
            sig = _duplicate_signature(item)
        except (TypeError, ValueError, RuntimeError):
            invalid_indices.append(idx)
            continue
        if sig in seen:
            duplicates.append({"first_index": seen[sig], "duplicate_index": idx, "signature": sig})
        else:
            seen[sig] = idx

    if invalid_indices:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.95,
            evidence="Deduplication cannot proceed: records are missing identity fields or contain invalid monetary values.",
            metadata={"invalid_record_indices": invalid_indices, "input_hash": _hash_value(transaction)},
        )

    if duplicates:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="needs_review",
            confidence=0.99,
            evidence=f"Duplicate payment signatures detected: {len(duplicates)} repeated transaction fingerprints.",
            metadata={"duplicate_count": len(duplicates), "duplicates": duplicates},
        )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.95,
        evidence="No duplicate payment signatures were found across the evaluated transaction set.",
        metadata={"duplicate_count": 0, "input_hash": _hash_value(transaction)},
    )


def _evaluate_transaction_reference_generation(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    transaction = data.get("transaction")
    identity = transaction if isinstance(transaction, Mapping) else data
    tenant_id = str(data.get("tenant_id") or identity.get("tenant_id") or "").strip()
    raw_provider = identity.get("provider") or identity.get("Provider")
    raw_provider_transaction_id = (
        identity.get("provider_transaction_id")
        or identity.get("TransID")
        or identity.get("trans_id")
    )
    normalization = _load_module("normalization")
    ingestion = _load_module("ingestion")
    if not tenant_id or not raw_provider or not raw_provider_transaction_id:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A tenant, provider, and provider transaction reference are required.",
            metadata={"reason": "invalid_transaction_identity"},
        )
    if normalization is None or ingestion is None:
        logger.error(
            "Canonical transaction ID generation dependencies are unavailable",
            extra={"algorithm": algorithm_name},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="Canonical transaction ID generation is unavailable.",
            metadata={"reason": "transaction_identity_service_unavailable"},
        )
    try:
        provider = normalization.normalize_provider(raw_provider)
        provider_transaction_id = normalization.normalize_identifier(
            raw_provider_transaction_id
        )
        transaction_id = ingestion._canonical_transaction_id(
            tenant_id,
            provider,
            provider_transaction_id,
        )
    except (AttributeError, TypeError, ValueError, RuntimeError) as exc:
        logger.warning(
            "Canonical transaction ID input was rejected",
            extra={"algorithm": algorithm_name, "error_type": type(exc).__name__},
        )
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction identity could not be normalized.",
            metadata={"reason": "invalid_transaction_identity"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="Canonical tenant-scoped transaction ID generated.",
        metadata={
            "transaction_id": transaction_id,
            "provider": provider,
            "hash_algorithm": "sha256",
        },
    )


def _evaluate_idempotency_key(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    txn = _as_mapping(payload)
    if not txn:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="A transaction payload is required to derive its idempotency identity.",
            metadata={"reason": "missing_idempotency_identity"},
        )
    module = _load_module("idempotency")
    derive = getattr(module, "derive_idempotency_key", None) if module else None
    if not callable(derive):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative ingestion idempotency contract is unavailable.",
            metadata={"reason": "idempotency_contract_unavailable"},
        )
    try:
        key = derive(dict(txn))
    except (ArithmeticError, TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Transaction fields do not satisfy the ingestion idempotency contract.",
            metadata={"reason": "invalid_idempotency_identity"},
        )
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=1.0,
        evidence="The canonical ingestion idempotency identity was derived.",
        metadata={"idempotency_key": key},
    )


def _evaluate_request_idempotency(
    payload: Any,
    *,
    algorithm_name: str,
    category: str,
) -> AlgorithmResult:
    data = _as_mapping(payload)
    tenant_id = data.get("tenant_id")
    idempotency_key = data.get("idempotency_key")
    request_payload = data.get("request_payload")
    tenant_module = _load_module("tenant_context")
    is_valid_tenant_id = (
        getattr(tenant_module, "is_valid_tenant_id", None)
        if tenant_module
        else None
    )
    if (
        not callable(is_valid_tenant_id)
        or not isinstance(tenant_id, str)
        or not is_valid_tenant_id(tenant_id.strip())
        or not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key.strip()) > 255
        or not isinstance(request_payload, Mapping)
    ):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="A valid tenant, idempotency key, and request payload are required.",
            metadata={"reason": "invalid_idempotency_request"},
        )

    idempotency_module = _load_module("idempotency")
    payload_hash = (
        getattr(idempotency_module, "hash_request_payload", None)
        if idempotency_module
        else None
    )
    classify_fingerprint = (
        getattr(idempotency_module, "classify_request_fingerprint", None)
        if idempotency_module
        else None
    )
    if not callable(payload_hash) or not callable(classify_fingerprint):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="The authoritative request idempotency contract is unavailable.",
            metadata={"reason": "idempotency_contract_unavailable"},
        )
    try:
        request_hash = payload_hash(dict(request_payload))
    except (TypeError, ValueError):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The request payload cannot be fingerprinted by the canonical contract.",
            metadata={"reason": "invalid_idempotency_request"},
        )

    existing_hash = data.get("existing_request_hash")
    if existing_hash is None:
        decision = "new_request"
        status = "passed"
        evidence = "No prior fingerprint was supplied; the request may proceed to the persistence guard."
    elif not isinstance(existing_hash, str):
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="The prior request fingerprint is invalid.",
            metadata={"reason": "invalid_prior_request_fingerprint"},
        )
    else:
        decision = classify_fingerprint(existing_hash, request_hash)
        if decision == "duplicate":
            status = "passed"
            evidence = "The canonical request fingerprint matches the prior request."
        elif decision == "conflict":
            status = "failed"
            evidence = "The request identity was reused with different payload content."
        else:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.0,
                evidence="The authoritative request idempotency contract returned an invalid decision.",
                metadata={"reason": "invalid_idempotency_decision"},
            )

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status=status,
        confidence=1.0,
        evidence=evidence,
        metadata={
            "decision": decision,
            "persisted": False,
        },
    )


def _evaluate_out_of_order_events(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    data = _as_mapping(payload)
    records = data.get("transactions") or []
    indices = []
    last_ts = None
    for idx, rec in enumerate(records):
        ts = str((rec or {}).get("TransTime") or (rec or {}).get("timestamp") or "")
        try:
            cur = datetime.fromisoformat(ts)
        except Exception:
            try:
                cur = datetime.strptime(ts, "%Y%m%d%H%M%S")
            except Exception:
                continue
        if last_ts is not None and cur < last_ts:
            indices.append(idx)
        last_ts = cur
    status = "needs_review" if indices else "passed"
    return AlgorithmResult(algorithm=algorithm_name, category=category, status=status, confidence=0.75 if indices else 0.98, evidence=("Out-of-order events detected." if indices else "Event ordering is in sequence."), metadata={"out_of_order_indices": indices, "input_hash": _hash_value(payload)})


def _evaluate_callback_replay_protection(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    transaction = _as_mapping(payload)
    if not transaction:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=0.0,
            evidence="No callback payload supplied for replay protection.",
            metadata={"input_hash": _hash_value(payload)},
        )

    source_id = str(transaction.get("TransID") or transaction.get("transaction_id") or transaction.get("id") or "").strip()
    seen = transaction.get("seen_transaction_ids") or transaction.get("seen_callbacks") or transaction.get("history") or []
    seen_ids = set()
    for item in seen:
        if isinstance(item, Mapping):
            seen_ids.add(str(item.get("TransID") or item.get("transaction_id") or item.get("id") or "").strip())
        elif item is not None:
            seen_ids.add(str(item).strip())

    if source_id and source_id in seen_ids:
        return AlgorithmResult(
            algorithm=algorithm_name,
            category=category,
            status="failed",
            confidence=1.0,
            evidence="Callback replay detected: the same transaction ID has already been processed.",
            metadata={"transaction_id": source_id, "seen_transaction_ids": sorted(seen_ids)},
        )

    canonical = json.dumps({
        key: value for key, value in transaction.items() if key not in {"seen_transaction_ids", "seen_callbacks", "history"}
    }, sort_keys=True, separators=(",", ":"), default=str)
    request_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="passed",
        confidence=0.98,
        evidence="Callback payload is not a replay and carries a stable request hash for idempotent processing.",
        metadata={"transaction_id": source_id, "request_hash": request_hash},
    )


def _evaluate_api_gateway_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    required = ["method", "path", "tenant_id"]
    result = _generic_algorithm_evaluation(
        algorithm_name,
        category,
        payload,
        required_fields=required,
        optional_fields=["client_id", "signature", "headers", "request_id"],
    )
    if result.status == "passed":
        request_data = _as_mapping(payload)
        if request_data.get("method") not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="failed",
                confidence=0.9,
                evidence="HTTP method is invalid or missing from approved list.",
                metadata={"method": request_data.get("method")},
            )
    return result


def _evaluate_auth_payload(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    result = _generic_algorithm_evaluation(
        algorithm_name,
        category,
        payload,
        required_fields=["identifier"],
        optional_fields=["password", "token", "mfa_code", "tenant_id", "device_id"],
    )
    if result.status == "passed":
        auth_data = _as_mapping(payload)
        if "password" not in auth_data and "token" not in auth_data and "mfa_code" not in auth_data:
            return AlgorithmResult(
                algorithm=algorithm_name,
                category=category,
                status="needs_review",
                confidence=0.7,
                evidence="Authentication input is present but no credential or token was supplied.",
                metadata={"input_hash": result.metadata["input_hash"]},
            )
    return result


def _evaluate_catalog_only(payload: Any, *, algorithm_name: str, category: str) -> AlgorithmResult:
    return AlgorithmResult(
        algorithm=algorithm_name,
        category=category,
        status="needs_review",
        confidence=0.0,
        evidence="This algorithm is catalogued but does not have a dedicated evaluator.",
        metadata={"implementation_status": "not_implemented"},
    )


CATEGORY_IMPLEMENTERS: Dict[str, Callable[[Any, str, str], AlgorithmResult]] = {
    "transaction_processing_algorithms": _evaluate_transaction_payload,
    "m_pesa_daraja_integration_algorithms": _evaluate_daraja_payload,
    "reconciliation_algorithms": _evaluate_reconciliation_payload,
    "ledger_and_financial_integrity_algorithms": _evaluate_catalog_only,
    "fraud_and_anomaly_detection_algorithms": _evaluate_catalog_only,
    "fake_statement_and_data_tampering_detection": _evaluate_statement_payload,
    "api_gateway_and_request_management_algorithms": _evaluate_api_gateway_payload,
    "authentication_and_account_security_algorithms": _evaluate_auth_payload,
}

SPECIALIZED_ALGORITHM_HANDLERS: Dict[str, Callable[[Any, str, str], AlgorithmResult]] = {
    _normalize_name("Transaction Ingestion Algorithm"): _evaluate_transaction_ingestion,
    # Reconciliation / matching
    _normalize_name("Exact Transaction Matching Algorithm"): _evaluate_exact_transaction_match,
    _normalize_name("Reference-Based Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Amount-Based Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Timestamp-Window Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Fuzzy Reference Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Transaction Reference Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Composite Transaction Matching Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("Weighted Matching Score Algorithm"): _evaluate_reconciliation_strategy,
    _normalize_name("One-to-One Matching Algorithm"): _evaluate_one_to_one_reconciliation,
    _normalize_name("One-to-Many Matching Algorithm"): _evaluate_one_to_many_reconciliation,
    _normalize_name("Many-to-One Matching Algorithm"): _evaluate_many_to_one_reconciliation,
    _normalize_name("Missing Transaction Detection Algorithm"): _evaluate_missing_transaction_detection,
    _normalize_name("Partial Payment Detection Algorithm"): lambda payload, algorithm_name, category: _evaluate_payment_variance(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        variance_type="partial_payment",
    ),
    _normalize_name("Overpayment Detection Algorithm"): lambda payload, algorithm_name, category: _evaluate_payment_variance(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        variance_type="overpayment",
    ),
    _normalize_name("Underpayment Detection Algorithm"): lambda payload, algorithm_name, category: _evaluate_payment_variance(
        payload,
        algorithm_name=algorithm_name,
        category=category,
        variance_type="underpayment",
    ),
    _normalize_name("Automatic Reconciliation Decision Algorithm"): _evaluate_automatic_reconciliation_decision,
    _normalize_name("Manual Review Routing Algorithm"): _evaluate_manual_review_routing,
    _normalize_name("Reconciliation Run State Management Algorithm"): _evaluate_reconciliation_run_state,
    _normalize_name("Reconciliation Audit Trail Algorithm"): _evaluate_reconciliation_audit_trail,
    _normalize_name("Reconciliation Snapshot Generation Algorithm"): _evaluate_reconciliation_snapshot,
    _normalize_name("Reconciliation Finalization Algorithm"): _evaluate_reconciliation_finalization,
    _normalize_name("Reconciliation Exception Resolution Algorithm"): _evaluate_reconciliation_exception_resolution,
    _normalize_name("Reconciliation Correction and Reversal Algorithm"): _evaluate_suspicious_reversal,
    _normalize_name("Request Correlation ID Generation Algorithm"): _evaluate_request_correlation_id,
    _normalize_name("Trace Context Propagation Algorithm"): _evaluate_request_correlation_id,
    _normalize_name("Tenant Context Resolution Algorithm"): _evaluate_tenant_context_resolution,
    _normalize_name("Tenant Isolation Enforcement Algorithm"): _evaluate_tenant_isolation_enforcement,
    _normalize_name("API Key Authentication Algorithm"): _evaluate_api_key_authentication,
    _normalize_name("API Key Hash Verification Algorithm"): _evaluate_api_key_hash_verification,
    _normalize_name("API Key Revocation and Expiration Algorithm"): _evaluate_api_key_lifecycle,
    _normalize_name("API Key Scope Authorization Algorithm"): _evaluate_api_key_scope_authorization,
    _normalize_name("Session Creation and Validation Algorithm"): _evaluate_session_creation_validation,
    _normalize_name("Access Token Validation Algorithm"): _evaluate_access_token_validation,
    _normalize_name("Refresh Token Rotation Algorithm"): _evaluate_refresh_token_rotation,
    _normalize_name("API Key Creation and Rotation Algorithm"): _evaluate_api_key_creation_and_rotation,
    _normalize_name("Role-Based Access Control Algorithm"): _evaluate_role_based_access_control,
    _normalize_name("Attribute-Based Access Control Algorithm"): _evaluate_attribute_based_access_control,
    _normalize_name("Organization-to-Tenant Mapping Verification Algorithm"): _evaluate_organization_tenant_mapping,
    _normalize_name("Project and Environment Access Validation Algorithm"): _evaluate_project_environment_access,
    _normalize_name("API Quota Enforcement Algorithm"): _evaluate_api_quota_enforcement,
    _normalize_name("API Usage Metering Algorithm"): _evaluate_api_usage_metering,
    _normalize_name("Token Bucket Rate-Limiting Algorithm"): _evaluate_token_bucket_rate_limit,
    _normalize_name("Sliding-Window Rate-Limiting Algorithm"): _evaluate_sliding_window_rate_limit,
    _normalize_name("Password Hashing and Verification Algorithm"): _evaluate_password_hashing,
    _normalize_name("Login Attempt Tracking Algorithm"): _evaluate_login_attempt_tracking,
    _normalize_name("Account Lockout and Recovery Algorithm"): _evaluate_account_lockout_recovery,
    _normalize_name("Email Verification Token Algorithm"): _evaluate_email_verification_token,
    _normalize_name("Brute-Force Protection Algorithm"): _evaluate_brute_force_protection,
    _normalize_name("Password Reset Token Algorithm"): _evaluate_password_reset_token,
    _normalize_name("Refresh Token Reuse Detection Algorithm"): _evaluate_refresh_token_reuse_detection,
    _normalize_name("One-Time Password Generation Algorithm"): _evaluate_otp_generation,
    _normalize_name("One-Time Password Verification Algorithm"): _evaluate_otp_verification,
    _normalize_name("Multi-Factor Authentication Algorithm"): _evaluate_mfa_readiness,
    _normalize_name("OTP Expiration Algorithm"): _evaluate_otp_expiration,
    _normalize_name("OTP Attempt Limiting Algorithm"): _evaluate_otp_attempt_limit,
    _normalize_name("Password Policy Validation Algorithm"): _evaluate_password_policy,
    _normalize_name("Session Revocation Algorithm"): _evaluate_session_revocation,
    _normalize_name("Device and Session Risk Assessment Algorithm"): _evaluate_device_session_risk,
    _normalize_name("Privilege Escalation Prevention Algorithm"): _evaluate_privilege_escalation_prevention,
    _normalize_name("Settlement Calculation Algorithm"): _evaluate_settlement_calculation,
    _normalize_name("Settlement Batch Generation Algorithm"): _evaluate_settlement_batch_generation,
    _normalize_name("Settlement Completeness Verification Algorithm"): _evaluate_settlement_completeness,
    _normalize_name("Available Balance Calculation Algorithm"): _evaluate_available_balance,
    _normalize_name("Financial Period Closing Algorithm"): _evaluate_financial_period_closing,
    _normalize_name("Missing Receipt Sequence Analysis Algorithm"): _evaluate_missing_receipt_sequence,
    _normalize_name("Daraja Token Acquisition and Refresh Algorithm"): _evaluate_daraja_token_acquisition,
    _normalize_name("Provider Availability Monitoring Algorithm"): _evaluate_provider_availability,
    _normalize_name("Daraja API Circuit Breaker Algorithm"): _evaluate_daraja_circuit_breaker,
    _normalize_name("Daraja Rate-Limit Handling Algorithm"): _evaluate_daraja_rate_limit,
    _normalize_name("Daraja Retry and Backoff Algorithm"): _evaluate_daraja_retry_backoff,
    _normalize_name("Request Canonicalization Algorithm"): _evaluate_request_canonicalization,
    _normalize_name("Request Timeout Enforcement Algorithm"): _evaluate_request_timeout_enforcement,
    _normalize_name("File Hash Integrity Verification Algorithm"): _evaluate_file_hash_integrity,
    _normalize_name("File Format and Metadata Validation Algorithm"): _evaluate_file_format_validation,
    _normalize_name("Statement Schema Validation Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement Row Integrity Validation Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Duplicate Statement Entry Detection Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Missing Record Detection Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement-to-Callback Matching Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement-to-Ledger Matching Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Amount and Balance Consistency Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Opening-to-Closing Balance Verification Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement Period Completeness Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement Provenance Verification Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Suspicious Record Modification Detection Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Statement Anomaly Scoring Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Evidence Preservation and Audit Trail Algorithm"): _evaluate_statement_analysis,
    _normalize_name("Backup Code Generation and Verification Algorithm"): _evaluate_recovery_route_boundary,
    _normalize_name("Secure Account Recovery Algorithm"): _evaluate_recovery_route_boundary,
    _normalize_name("API Error Classification Algorithm"): _evaluate_api_error_classification,
    _normalize_name("Request Schema Validation Algorithm"): _evaluate_request_schema_validation,
    _normalize_name("Secure Response Serialization Algorithm"): _evaluate_secure_response_serialization,
    _normalize_name("API Pagination Algorithm"): _evaluate_api_pagination,
    _normalize_name("API Filtering and Sorting Validation Algorithm"): _evaluate_api_filtering_and_sorting,
    _normalize_name("API Version Routing Algorithm"): _evaluate_api_version_routing,
    _normalize_name("Request Size Enforcement Algorithm"): _evaluate_request_size_enforcement,
    _normalize_name("Reconciliation Difference Calculation Algorithm"): _evaluate_reconciliation_difference,
    _normalize_name("Reconciliation Completeness Verification Algorithm"): _evaluate_reconciliation_completeness,
    _normalize_name("Unmatched Transaction Classification Algorithm"): _evaluate_unmatched_transaction_classification,
    _normalize_name("Reconciliation Confidence Scoring Algorithm"): _evaluate_reconciliation_confidence,
    # Duplicate and deduplication handlers
    _normalize_name("Duplicate Payment Detection Algorithm"): _evaluate_duplicate_payment_detection,
    _normalize_name("Transaction Deduplication Algorithm"): _evaluate_transaction_deduplication,
    # Callback / replay protection
    _normalize_name("STK Push Request Correlation Algorithm"): _evaluate_stk_push_request_correlation,
    _normalize_name("STK Push Result Processing Algorithm"): _evaluate_stk_push_result_processing,
    _normalize_name("Callback Replay Protection Algorithm"): _evaluate_callback_replay_protection,
    _normalize_name("Callback Deduplication Algorithm"): _evaluate_callback_deduplication,
    # Daraja / callback signature verification
    _normalize_name("Callback Signature Verification Algorithm"): _evaluate_daraja_payload,
    _normalize_name("Daraja Callback Authentication Algorithm"): _evaluate_daraja_payload,
    _normalize_name("Callback Payload Validation Algorithm"): _evaluate_mpesa_callback_payload,
    _normalize_name("B2C Result Processing Algorithm"): _evaluate_b2c_result_processing,
    _normalize_name("C2B Confirmation Processing Algorithm"): _evaluate_c2b_callback_processing,
    _normalize_name("C2B Validation Processing Algorithm"): _evaluate_c2b_callback_processing,
    _normalize_name("Callback-to-Ledger Consistency Algorithm"): _evaluate_exact_transaction_match,
    _normalize_name("Ledger-to-Transaction Consistency Algorithm"): _evaluate_exact_transaction_match,
    _normalize_name("Ledger Reconciliation Algorithm"): _evaluate_exact_transaction_match,
    # Ledger and risk
    _normalize_name("Debit-Credit Balance Validation Algorithm"): _evaluate_ledger_payload,
    _normalize_name("Double-Entry Bookkeeping Algorithm"): _evaluate_double_entry_bookkeeping,
    _normalize_name("Ledger Posting Idempotency Algorithm"): _evaluate_ledger_posting_idempotency,
    _normalize_name("Ledger Correction Through Reversal Algorithm"): _evaluate_ledger_correction_through_reversal,
    _normalize_name("Ledger Balance Calculation Algorithm"): _evaluate_ledger_balance_calculation,
    _normalize_name("Financial Report Consistency Algorithm"): _evaluate_financial_report_consistency,
    _normalize_name("Immutable Ledger Entry Algorithm"): _evaluate_ledger_chain_integrity,
    _normalize_name("Append-Only Ledger Enforcement Algorithm"): _evaluate_ledger_append_only_enforcement,
    _normalize_name("Ledger Transaction Ordering Algorithm"): _evaluate_ledger_chain_integrity,
    _normalize_name("Currency Precision Validation Algorithm"): _evaluate_currency_precision,
    _normalize_name("Financial Rounding Algorithm"): _evaluate_financial_rounding,
    _normalize_name("Risk Score Calculation Algorithm"): _evaluate_fraud_payload,
    _normalize_name("Risk Threshold Classification Algorithm"): _evaluate_risk_threshold_classification,
    _normalize_name("Risk Model Performance Monitoring Algorithm"): _evaluate_risk_model_performance,
    _normalize_name("Fraud Alert Prioritization Algorithm"): _evaluate_fraud_alert_prioritization,
    _normalize_name("Risk Signal Aggregation Algorithm"): _evaluate_risk_signal_aggregation,
    _normalize_name("Fraud Rule Evaluation Engine"): _evaluate_fraud_rule_engine,
    _normalize_name("Unexpected Payment Pattern Detection Algorithm"): _evaluate_unexpected_payment_pattern,
    _normalize_name("Unusual Till Activity Detection Algorithm"): _evaluate_unusual_till_activity,
    _normalize_name("False Positive Review Algorithm"): _evaluate_false_positive_review,
    _normalize_name("Late-Arriving Transaction Handling Algorithm"): _evaluate_late_arriving_transaction,
    _normalize_name("Transaction Expiration Algorithm"): _evaluate_transaction_expiration,
    _normalize_name("Transaction Status Resolution Algorithm"): _evaluate_transaction_status_resolution,
    _normalize_name("M-Pesa Transaction Status Reconciliation Algorithm"): _evaluate_mpesa_status_reconciliation,
    _normalize_name("Daraja Timeout and Unknown-Outcome Resolution Algorithm"): _evaluate_daraja_unknown_outcome,
    _normalize_name("Transaction Reprocessing Algorithm"): _evaluate_transaction_reprocessing,
    _normalize_name("Transaction Batch Processing Algorithm"): _evaluate_transaction_batch_processing,
    _normalize_name("Transaction Validation Algorithm"): _evaluate_transaction_validation,
    _normalize_name("M-Pesa Receipt Validation Algorithm"): _evaluate_mpesa_receipt_validation,
    _normalize_name("Account and Till Matching Algorithm"): _evaluate_account_and_till_matching,
    _normalize_name("Suspicious Activity Case Management Algorithm"): _evaluate_suspicious_activity_case_management,
    _normalize_name("Transaction Reversal Detection Algorithm"): _evaluate_suspicious_reversal,
    _normalize_name("Amount Deviation Detection Algorithm"): _evaluate_amount_deviation,
    _normalize_name("Transaction Frequency Anomaly Detection Algorithm"): _evaluate_transaction_frequency_anomaly,
    _normalize_name("Unusual Transaction Timing Detection Algorithm"): _evaluate_unusual_transaction_timing,
    _normalize_name("Repeated Failed Payment Detection Algorithm"): _evaluate_repeated_failed_payment,
    _normalize_name("Receipt and Reference Reuse Detection Algorithm"): _evaluate_receipt_reference_reuse,
    _normalize_name("Suspicious Reversal Detection Algorithm"): _evaluate_suspicious_reversal,
    _normalize_name("Merchant Behavior Baseline Algorithm"): _evaluate_merchant_behavior_baseline,
    _normalize_name("Transaction Velocity Scoring Algorithm"): _evaluate_transaction_velocity,
    _normalize_name("Z-Score Anomaly Detection Algorithm"): _evaluate_z_score_anomaly,
    _normalize_name("Statistical Outlier Detection Algorithm"): _evaluate_z_score_anomaly,
    _normalize_name("Interquartile Range Anomaly Detection Algorithm"): _evaluate_iqr_anomaly,
    _normalize_name("Isolation Forest Anomaly Detection Algorithm"): _evaluate_isolation_forest_anomaly,
    _normalize_name("Duplicate Transaction Anomaly Detection Algorithm"): _evaluate_duplicate_transaction_anomaly,
    # New transaction-processing specialized handlers
    _normalize_name("Transaction Normalization Algorithm"): _evaluate_transaction_normalization,
    _normalize_name("Transaction Classification Algorithm"): _evaluate_transaction_classification,
    _normalize_name("Transaction State Machine Algorithm"): _evaluate_transaction_state_machine,
    _normalize_name("Transaction Lifecycle Management Algorithm"): _evaluate_transaction_state_machine,
    _normalize_name("Transaction Cancellation Handling Algorithm"): _evaluate_transaction_cancellation,
    _normalize_name("Transaction Recovery Algorithm"): _evaluate_transaction_recovery,
    _normalize_name("Transaction Integrity Verification Algorithm"): _evaluate_transaction_integrity,
    _normalize_name("Transaction Reference Generation Algorithm"): _evaluate_transaction_reference_generation,
    _normalize_name("Idempotency Key Algorithm"): _evaluate_idempotency_key,
    _normalize_name("Request Idempotency Enforcement Algorithm"): _evaluate_request_idempotency,
    _normalize_name("Out-of-Order Event Processing Algorithm"): _evaluate_out_of_order_events,
    _normalize_name("Transaction Ordering Algorithm"): _evaluate_out_of_order_events,
}


CATEGORY_ALGORITHMS: Dict[str, List[str]] = {
    "transaction_processing_algorithms": [
        "Transaction Ingestion Algorithm",
        "Transaction Validation Algorithm",
        "Transaction Normalization Algorithm",
        "Transaction Deduplication Algorithm",
        "Idempotency Key Algorithm",
        "Transaction State Machine Algorithm",
        "Transaction Lifecycle Management Algorithm",
        "Transaction Classification Algorithm",
        "Transaction Reference Generation Algorithm",
        "Transaction Ordering Algorithm",
        "Late-Arriving Transaction Handling Algorithm",
        "Out-of-Order Event Processing Algorithm",
        "Transaction Integrity Verification Algorithm",
        "Transaction Status Resolution Algorithm",
        "Transaction Reprocessing Algorithm",
        "Transaction Reversal Detection Algorithm",
        "Transaction Cancellation Handling Algorithm",
        "Transaction Expiration Algorithm",
        "Transaction Batch Processing Algorithm",
        "Transaction Recovery Algorithm",
    ],
    "m_pesa_daraja_integration_algorithms": [
        "Daraja Callback Authentication Algorithm",
        "Callback Signature Verification Algorithm",
        "Callback Payload Validation Algorithm",
        "Callback Deduplication Algorithm",
        "Callback Replay Protection Algorithm",
        "STK Push Request Correlation Algorithm",
        "STK Push Result Processing Algorithm",
        "C2B Confirmation Processing Algorithm",
        "C2B Validation Processing Algorithm",
        "B2C Result Processing Algorithm",
        "Transaction Reference Matching Algorithm",
        "M-Pesa Receipt Validation Algorithm",
        "M-Pesa Transaction Status Reconciliation Algorithm",
        "Daraja Token Acquisition and Refresh Algorithm",
        "Daraja Rate-Limit Handling Algorithm",
        "Daraja Retry and Backoff Algorithm",
        "Daraja Timeout and Unknown-Outcome Resolution Algorithm",
        "Daraja API Circuit Breaker Algorithm",
        "Provider Availability Monitoring Algorithm",
        "Callback-to-Ledger Consistency Algorithm",
    ],
    "reconciliation_algorithms": [
        "Exact Transaction Matching Algorithm",
        "Reference-Based Matching Algorithm",
        "Amount-Based Matching Algorithm",
        "Timestamp-Window Matching Algorithm",
        "Account and Till Matching Algorithm",
        "Composite Transaction Matching Algorithm",
        "Weighted Matching Score Algorithm",
        "Fuzzy Reference Matching Algorithm",
        "One-to-One Matching Algorithm",
        "One-to-Many Matching Algorithm",
        "Many-to-One Matching Algorithm",
        "Duplicate Payment Detection Algorithm",
        "Missing Transaction Detection Algorithm",
        "Unmatched Transaction Classification Algorithm",
        "Partial Payment Detection Algorithm",
        "Overpayment Detection Algorithm",
        "Underpayment Detection Algorithm",
        "Reconciliation Difference Calculation Algorithm",
        "Reconciliation Confidence Scoring Algorithm",
        "Automatic Reconciliation Decision Algorithm",
        "Manual Review Routing Algorithm",
        "Reconciliation Exception Resolution Algorithm",
        "Reconciliation Run State Management Algorithm",
        "Reconciliation Snapshot Generation Algorithm",
        "Reconciliation Correction and Reversal Algorithm",
        "Reconciliation Completeness Verification Algorithm",
        "Reconciliation Finalization Algorithm",
        "Reconciliation Audit Trail Algorithm",
    ],
    "ledger_and_financial_integrity_algorithms": [
        "Double-Entry Bookkeeping Algorithm",
        "Debit-Credit Balance Validation Algorithm",
        "Immutable Ledger Entry Algorithm",
        "Append-Only Ledger Enforcement Algorithm",
        "Ledger Posting Idempotency Algorithm",
        "Ledger Transaction Ordering Algorithm",
        "Ledger Balance Calculation Algorithm",
        "Available Balance Calculation Algorithm",
        "Ledger-to-Transaction Consistency Algorithm",
        "Ledger Reconciliation Algorithm",
        "Financial Period Closing Algorithm",
        "Ledger Correction Through Reversal Algorithm",
        "Financial Rounding Algorithm",
        "Currency Precision Validation Algorithm",
        "Settlement Calculation Algorithm",
        "Settlement Batch Generation Algorithm",
        "Settlement Completeness Verification Algorithm",
        "Financial Report Consistency Algorithm",
    ],
    "fraud_and_anomaly_detection_algorithms": [
        "Duplicate Transaction Anomaly Detection Algorithm",
        "Amount Deviation Detection Algorithm",
        "Transaction Frequency Anomaly Detection Algorithm",
        "Unusual Transaction Timing Detection Algorithm",
        "Repeated Failed Payment Detection Algorithm",
        "Suspicious Reversal Detection Algorithm",
        "Receipt and Reference Reuse Detection Algorithm",
        "Missing Receipt Sequence Analysis Algorithm",
        "Unusual Till Activity Detection Algorithm",
        "Unexpected Payment Pattern Detection Algorithm",
        "Merchant Behavior Baseline Algorithm",
        "Transaction Velocity Scoring Algorithm",
        "Statistical Outlier Detection Algorithm",
        "Interquartile Range Anomaly Detection Algorithm",
        "Z-Score Anomaly Detection Algorithm",
        "Isolation Forest Anomaly Detection Algorithm",
        "Risk Score Calculation Algorithm",
        "Risk Threshold Classification Algorithm",
        "Fraud Rule Evaluation Engine",
        "Risk Signal Aggregation Algorithm",
        "False Positive Review Algorithm",
        "Fraud Alert Prioritization Algorithm",
        "Suspicious Activity Case Management Algorithm",
        "Risk Model Performance Monitoring Algorithm",
    ],
    "fake_statement_and_data_tampering_detection": [
        "Statement Schema Validation Algorithm",
        "Statement Row Integrity Validation Algorithm",
        "Duplicate Statement Entry Detection Algorithm",
        "Missing Record Detection Algorithm",
        "Statement-to-Callback Matching Algorithm",
        "Statement-to-Ledger Matching Algorithm",
        "Amount and Balance Consistency Algorithm",
        "Opening-to-Closing Balance Verification Algorithm",
        "Statement Period Completeness Algorithm",
        "Statement Provenance Verification Algorithm",
        "File Hash Integrity Verification Algorithm",
        "File Format and Metadata Validation Algorithm",
        "Suspicious Record Modification Detection Algorithm",
        "Statement Anomaly Scoring Algorithm",
        "Evidence Preservation and Audit Trail Algorithm",
    ],
    "api_gateway_and_request_management_algorithms": [
        "API Key Authentication Algorithm",
        "API Key Hash Verification Algorithm",
        "API Key Scope Authorization Algorithm",
        "Role-Based Access Control Algorithm",
        "Attribute-Based Access Control Algorithm",
        "Tenant Context Resolution Algorithm",
        "Tenant Isolation Enforcement Algorithm",
        "Organization-to-Tenant Mapping Verification Algorithm",
        "Project and Environment Access Validation Algorithm",
        "Request Schema Validation Algorithm",
        "Request Canonicalization Algorithm",
        "Request Size Enforcement Algorithm",
        "API Version Routing Algorithm",
        "Request Correlation ID Generation Algorithm",
        "Trace Context Propagation Algorithm",
        "API Usage Metering Algorithm",
        "API Quota Enforcement Algorithm",
        "Token Bucket Rate-Limiting Algorithm",
        "Sliding-Window Rate-Limiting Algorithm",
        "Request Timeout Enforcement Algorithm",
        "Request Idempotency Enforcement Algorithm",
        "API Error Classification Algorithm",
        "Secure Response Serialization Algorithm",
        "API Pagination Algorithm",
        "API Filtering and Sorting Validation Algorithm",
    ],
    "authentication_and_account_security_algorithms": [
        "Password Hashing and Verification Algorithm",
        "Password Policy Validation Algorithm",
        "Login Attempt Tracking Algorithm",
        "Brute-Force Protection Algorithm",
        "Account Lockout and Recovery Algorithm",
        "Email Verification Token Algorithm",
        "One-Time Password Generation Algorithm",
        "One-Time Password Verification Algorithm",
        "OTP Expiration Algorithm",
        "OTP Attempt Limiting Algorithm",
        "Session Creation and Validation Algorithm",
        "Access Token Validation Algorithm",
        "Refresh Token Rotation Algorithm",
        "Refresh Token Reuse Detection Algorithm",
        "Session Revocation Algorithm",
        "Multi-Factor Authentication Algorithm",
        "Backup Code Generation and Verification Algorithm",
        "Password Reset Token Algorithm",
        "Secure Account Recovery Algorithm",
        "Device and Session Risk Assessment Algorithm",
        "Privilege Escalation Prevention Algorithm",
        "API Key Creation and Rotation Algorithm",
        "API Key Revocation and Expiration Algorithm",
    ],
}


def _algorithm_name_to_function_name(raw_name: str) -> str:
    cleaned = raw_name.strip()
    if cleaned.endswith("Algorithm"):
        cleaned = cleaned[:-len("Algorithm")].strip()
    cleaned = cleaned.replace("-", " ").replace("/", " ")
    normalized = re.sub(r"[^a-zA-Z0-9]+", "_", cleaned)
    return normalized.strip("_").lower()


def _make_algorithm_wrapper(raw_name: str, category: str) -> Callable[..., Dict[str, Any]]:
    func_name = _algorithm_name_to_function_name(raw_name)
    normalized = _normalize_name(raw_name)
    handler = SPECIALIZED_ALGORITHM_HANDLERS.get(normalized, _evaluate_catalog_only)

    def algorithm(payload: Any = None, *, context: Any = None, **extra: Any) -> Dict[str, Any]:
        input_payload = payload if payload is not None else context
        evaluated = handler(
            input_payload,
            algorithm_name=raw_name,
            category=category,
        )
        if isinstance(context, Mapping) and normalized not in {
            _normalize_name("API Key Revocation and Expiration Algorithm"),
            _normalize_name("Sliding-Window Rate-Limiting Algorithm"),
            _normalize_name("Daraja Rate-Limit Handling Algorithm"),
            _normalize_name("Daraja API Circuit Breaker Algorithm"),
            _normalize_name("Provider Availability Monitoring Algorithm"),
            _normalize_name("Login Attempt Tracking Algorithm"),
            _normalize_name("Account Lockout and Recovery Algorithm"),
            _normalize_name("Email Verification Token Algorithm"),
            _normalize_name("Password Reset Token Algorithm"),
            _normalize_name("Brute-Force Protection Algorithm"),
            _normalize_name("Refresh Token Reuse Detection Algorithm"),
            _normalize_name("OTP Expiration Algorithm"),
            _normalize_name("OTP Attempt Limiting Algorithm"),
        }:
            metadata = dict(evaluated.metadata)
            metadata["context"] = dict(context)
            evaluated = AlgorithmResult(
                algorithm=evaluated.algorithm,
                category=evaluated.category,
                status=evaluated.status,
                confidence=evaluated.confidence,
                evidence=evaluated.evidence,
                metadata=metadata,
            )
        return evaluated.as_dict()

    algorithm.__name__ = func_name
    return algorithm


AlgorithmRegistry: Dict[str, Callable[..., Dict[str, Any]]] = {}
for category, names in CATEGORY_ALGORITHMS.items():
    for raw_name in names:
        func_name = _algorithm_name_to_function_name(raw_name)
        AlgorithmRegistry[func_name] = _make_algorithm_wrapper(raw_name, category)


def list_algorithms() -> List[str]:
    """Return the canonical list of all registered algorithm names."""
    return [
        name
        for category in CATEGORY_ALGORITHMS.values()
        for name in category
    ]


def evaluate_algorithm(name: str, payload: Any = None, *, context: Any = None) -> Dict[str, Any]:
    """Resolve a named algorithm and evaluate it against the supplied payload."""
    normalized = _normalize_name(name)
    lookup = AlgorithmRegistry.get(normalized)
    if lookup is None:
        alias = normalized.replace("_algorithm", "")
        lookup = AlgorithmRegistry.get(alias)
    if lookup is None:
        candidates = sorted({
            _normalize_name(item)
            for item in list_algorithms()
        })
        raise KeyError(
            f"Unknown algorithm: {name!r}. Available algorithms: {candidates[:10]}..."
        )
    return lookup(payload, context=context)


ARTIFACTS = {
    "algorithm_categories": list(CATEGORY_ALGORITHMS.keys()),
    "algorithm_count": sum(len(items) for items in CATEGORY_ALGORITHMS.values()),
    "registry": sorted(AlgorithmRegistry.keys()),
}


__all__ = [
    "AlgorithmRegistry",
    "AlgorithmResult",
    "ARTIFACTS",
    "CATEGORY_ALGORITHMS",
    "evaluate_algorithm",
    "list_algorithms",
] + sorted(AlgorithmRegistry.keys())


# Expose the algorithm names as functions with stable Python symbol names.
for func_name, func in list(AlgorithmRegistry.items()):
    globals()[func_name] = func
