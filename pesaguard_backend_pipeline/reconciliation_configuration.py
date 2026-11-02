"""Shared helpers for testing and applying tenant reconciliation source pairs."""

from __future__ import annotations

import json
import re
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Mapping, Optional

from financial_sources import (
    FINANCIAL_SOURCE_ROLES,
    RECONCILIATION_METHOD_SOURCE_ROLES,
    SUPPORTED_FINANCIAL_SOURCE_IDS,
)
from models import Transaction
from reconciliation_engine import ReconciliationEngine


SOURCE_PROVIDER_IDS = {
    "safaricom-api": "safaricom",
}
RECONCILIATION_CONFIGURATION_FIELDS = {
    "name",
    "method",
    "primary_source_id",
    "primary_source_role",
    "comparison_source_id",
    "comparison_source_role",
    "reference_field",
    "amount_tolerance",
    "time_window_minutes",
    "time_zone",
    "processing_mode",
    "exception_severity",
    "require_manual_review",
}
RECONCILIATION_CONFIGURATION_OPTIONAL_FIELDS = {"workflows", "source_streams"}
RECONCILIATION_WORKFLOW_FIELDS = {"method", "primary_source_id", "comparison_source_id"}
RECONCILIATION_STREAMS = {"payments", "refunds", "settlements", "adjustments"}
MATCHING_PASS_IDS = {"exact", "composite", "fuzzy"}
EXCEPTION_ROUTING_TARGETS = {"manual_review", "suspense_ledger", "dead_letter_queue"}
DEFAULT_MATCHING_PASSES = [
    {
        "id": "exact",
        "enabled": True,
        "order": 1,
        "primary_field": "provider_reference",
        "comparison_field": "reference",
    },
    {
        "id": "composite",
        "enabled": True,
        "order": 2,
        "signals": ["amount", "phone"],
        "time_window_minutes": 15,
    },
    {
        "id": "fuzzy",
        "enabled": True,
        "order": 3,
        "primary_field": "customer_name",
        "comparison_field": "debtor_name",
        "threshold": 0.85,
    },
]
DEFAULT_FRAUD_GUARDRAILS = {
    "anomaly_detection_enabled": False,
    "velocity_enabled": False,
    "velocity_limit_per_minute": 20,
    "isolation_forest_enabled": False,
}


def protect_reconciliation_configuration(configuration: Mapping[str, Any]) -> Dict[str, Any]:
    protected = dict(configuration)
    matching_passes = protected.pop("matching_passes", None)
    if matching_passes is not None:
        from data_protection import encrypt_value

        protected["matching_passes_encrypted"] = encrypt_value(matching_passes)
    return protected


def unprotect_reconciliation_configuration(configuration: Mapping[str, Any]) -> Dict[str, Any]:
    unprotected = dict(configuration)
    encrypted_passes = unprotected.pop("matching_passes_encrypted", None)
    if encrypted_passes is not None:
        from data_protection import decrypt_value

        matching_passes = decrypt_value(encrypted_passes)
        if not isinstance(matching_passes, list):
            raise ValueError("stored reconciliation mapping is invalid")
        unprotected["matching_passes"] = matching_passes
    return unprotected


def validate_matching_policy(
    matching_passes: Any,
    exception_routing: Any,
    fraud_guardrails: Any,
    *,
    time_window_minutes: int,
) -> Optional[Dict[str, Any]]:
    if matching_passes is None:
        matching_passes = [dict(item) for item in DEFAULT_MATCHING_PASSES]
        matching_passes[1]["time_window_minutes"] = time_window_minutes
    if exception_routing is None:
        exception_routing = "manual_review"
    if fraud_guardrails is None:
        fraud_guardrails = DEFAULT_FRAUD_GUARDRAILS
    if (
        not isinstance(matching_passes, list)
        or len(matching_passes) != 3
        or not isinstance(exception_routing, str)
        or exception_routing not in EXCEPTION_ROUTING_TARGETS
        or not isinstance(fraud_guardrails, dict)
        or set(fraud_guardrails) != set(DEFAULT_FRAUD_GUARDRAILS)
    ):
        return None

    by_id: Dict[str, Dict[str, Any]] = {}
    for candidate in matching_passes:
        if not isinstance(candidate, dict):
            return None
        pass_id = candidate.get("id")
        if pass_id in by_id:
            return None
        if pass_id == "exact":
            valid = (
                set(candidate) == {
                    "id", "enabled", "order", "primary_field", "comparison_field",
                }
                and candidate.get("primary_field") in {
                    "provider_reference", "transaction_id", "invoice_id",
                }
                and candidate.get("comparison_field") in {
                    "reference", "internal_ref", "invoice_id",
                }
            )
        elif pass_id == "composite":
            signals = candidate.get("signals")
            valid = (
                set(candidate) == {
                    "id", "enabled", "order", "signals", "time_window_minutes",
                }
                and isinstance(signals, list)
                and 1 <= len(signals) <= 2
                and all(signal in {"amount", "phone"} for signal in signals)
                and len(set(signals)) == len(signals)
                and type(candidate.get("time_window_minutes")) is int
                and 1 <= candidate["time_window_minutes"] <= 10080
            )
        elif pass_id == "fuzzy":
            threshold = candidate.get("threshold")
            valid = (
                set(candidate) == {
                    "id", "enabled", "order", "primary_field", "comparison_field", "threshold",
                }
                and candidate.get("primary_field") == "customer_name"
                and candidate.get("comparison_field") in {"debtor_name", "customer_name", "name"}
                and type(threshold) in {int, float}
                and 0.70 <= threshold <= 1.0
            )
        else:
            return None
        if (
            not valid
            or type(candidate.get("enabled")) is not bool
            or type(candidate.get("order")) is not int
            or not 1 <= candidate["order"] <= 3
        ):
            return None
        by_id[pass_id] = dict(candidate)
    if set(by_id) != MATCHING_PASS_IDS or sorted(item["order"] for item in by_id.values()) != [1, 2, 3]:
        return None
    composite_pass = by_id["composite"]
    if composite_pass["time_window_minutes"] != time_window_minutes:
        return None
    if any(type(value) is not bool for value in (
        fraud_guardrails.get("anomaly_detection_enabled"),
        fraud_guardrails.get("velocity_enabled"),
        fraud_guardrails.get("isolation_forest_enabled"),
    )):
        return None
    velocity_limit = fraud_guardrails.get("velocity_limit_per_minute")
    if type(velocity_limit) is not int or not 1 <= velocity_limit <= 1000:
        return None
    return {
        "matching_passes": sorted(by_id.values(), key=lambda item: item["order"]),
        "exception_routing": exception_routing,
        "fraud_guardrails": dict(fraud_guardrails),
    }


def validate_reconciliation_configuration(payload: Any) -> Optional[Dict[str, Any]]:
    optional_fields = RECONCILIATION_CONFIGURATION_OPTIONAL_FIELDS | {
        "matching_passes",
        "exception_routing",
        "fraud_guardrails",
    }
    if (
        not isinstance(payload, dict)
        or not RECONCILIATION_CONFIGURATION_FIELDS.issubset(payload)
        or not set(payload).issubset(RECONCILIATION_CONFIGURATION_FIELDS | optional_fields)
    ):
        return None
    try:
        if len(json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")) > 8192:
            return None
    except (TypeError, ValueError, OverflowError):
        return None

    name = payload.get("name")
    method = payload.get("method")
    primary_source_id = payload.get("primary_source_id")
    primary_source_role = payload.get("primary_source_role")
    comparison_source_id = payload.get("comparison_source_id")
    comparison_source_role = payload.get("comparison_source_role")
    method_roles = RECONCILIATION_METHOD_SOURCE_ROLES.get(method) if isinstance(method, str) else None
    valid_source = lambda value: isinstance(value, str) and value in SUPPORTED_FINANCIAL_SOURCE_IDS
    valid_role = lambda value: isinstance(value, str) and value in {
        "payment_source", "bank_settlement", "pos_sales", "ledger",
    }

    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name.strip()) > 100
        or method_roles is None
        or not valid_source(primary_source_id)
        or not valid_role(primary_source_role)
        or FINANCIAL_SOURCE_ROLES.get(primary_source_id) != primary_source_role
        or not valid_source(comparison_source_id)
        or not valid_role(comparison_source_role)
        or FINANCIAL_SOURCE_ROLES.get(comparison_source_id) != comparison_source_role
        or method_roles != (primary_source_role, comparison_source_role)
        or primary_source_id == comparison_source_id
        or payload.get("reference_field") != "provider_reference"
        or not isinstance(payload.get("amount_tolerance"), str)
        or not re.fullmatch(r"(?:0|[1-9][0-9]{0,15})(?:\.[0-9]{1,4})?", payload["amount_tolerance"])
        or type(payload.get("time_window_minutes")) is not int
        or not 1 <= payload["time_window_minutes"] <= 10080
        or not isinstance(payload.get("time_zone"), str)
        or payload["time_zone"] not in {"Africa/Nairobi", "UTC"}
        or payload.get("processing_mode") != "manual"
        or payload.get("exception_severity") != "medium"
        or payload.get("require_manual_review") is not True
    ):
        return None

    policy_fields = {"matching_passes", "exception_routing", "fraud_guardrails"}
    policy = None
    if policy_fields.intersection(payload):
        policy = validate_matching_policy(
            payload.get("matching_passes"),
            payload.get("exception_routing"),
            payload.get("fraud_guardrails"),
            time_window_minutes=payload["time_window_minutes"],
        )
        if policy is None:
            return None
    normalized = {**payload, **(policy or {}), "name": name.strip()}
    raw_workflows = payload.get("workflows")
    if raw_workflows is None:
        if "workflows" in payload:
            return None
        workflows = [{
            "method": method,
            "primary_source_id": primary_source_id,
            "comparison_source_id": comparison_source_id,
        }]
    else:
        if not isinstance(raw_workflows, list) or not 1 <= len(raw_workflows) <= 8:
            return None
        workflows = []
        seen_methods = set()
        for workflow in raw_workflows:
            if not isinstance(workflow, dict) or set(workflow) != RECONCILIATION_WORKFLOW_FIELDS:
                return None
            workflow_method = workflow.get("method")
            workflow_primary = workflow.get("primary_source_id")
            workflow_comparison = workflow.get("comparison_source_id")
            workflow_roles = (
                RECONCILIATION_METHOD_SOURCE_ROLES.get(workflow_method)
                if isinstance(workflow_method, str)
                else None
            )
            if (
                not isinstance(workflow_method, str)
                or workflow_method in seen_methods
                or workflow_roles is None
                or not valid_source(workflow_primary)
                or not valid_source(workflow_comparison)
                or workflow_primary == workflow_comparison
                or FINANCIAL_SOURCE_ROLES.get(workflow_primary) != workflow_roles[0]
                or FINANCIAL_SOURCE_ROLES.get(workflow_comparison) != workflow_roles[1]
            ):
                return None
            seen_methods.add(workflow_method)
            workflows.append({
                "method": workflow_method,
                "primary_source_id": workflow_primary,
                "comparison_source_id": workflow_comparison,
            })
        if workflows[0] != {
            "method": method,
            "primary_source_id": primary_source_id,
            "comparison_source_id": comparison_source_id,
        }:
            return None

    connected_sources = {workflows[0]["primary_source_id"], workflows[0]["comparison_source_id"]}
    changed = True
    while changed:
        changed = False
        for workflow in workflows:
            if workflow["primary_source_id"] in connected_sources or workflow["comparison_source_id"] in connected_sources:
                for source_id in (workflow["primary_source_id"], workflow["comparison_source_id"]):
                    if source_id not in connected_sources:
                        connected_sources.add(source_id)
                        changed = True
    if any(
        workflow["primary_source_id"] not in connected_sources
        or workflow["comparison_source_id"] not in connected_sources
        for workflow in workflows
    ):
        return None

    if "workflows" in payload:
        normalized["workflows"] = workflows
    if "source_streams" in payload:
        source_streams = payload["source_streams"]
        used_sources = {
            source_id
            for workflow in workflows
            for source_id in (workflow["primary_source_id"], workflow["comparison_source_id"])
        }
        if (
            not isinstance(source_streams, dict)
            or set(source_streams) != used_sources
            or any(
                not isinstance(streams, list)
                or not 1 <= len(streams) <= len(RECONCILIATION_STREAMS)
                or any(not isinstance(stream, str) or stream not in RECONCILIATION_STREAMS for stream in streams)
                or len(set(streams)) != len(streams)
                for streams in source_streams.values()
            )
        ):
            return None
        normalized["source_streams"] = source_streams
    elif "workflows" in payload and len(workflows) > 1:
        return None
    return normalized


def provider_id_for_source(source_id: str) -> str:
    return SOURCE_PROVIDER_IDS.get(source_id, source_id)


def fetch_source_transactions(
    session: Any,
    tenant_id: str,
    source_id: str,
    *,
    limit: int = 500,
) -> List[Transaction]:
    return (
        session.query(Transaction)
        .filter(
            Transaction.tenant_id == tenant_id,
            Transaction.provider == provider_id_for_source(source_id),
        )
        .order_by(Transaction.created_at.desc())
        .limit(max(1, min(limit, 500)))
        .all()
    )


def transaction_event(row: Transaction) -> Dict[str, Any]:
    payload = dict(row.raw_payload) if isinstance(row.raw_payload, Mapping) else {}
    reference = _provider_reference(payload)
    event = {
        **payload,
        "TransID": payload.get("TransID") or row.provider_transaction_id or row.trans_id,
        "TransAmount": payload.get("TransAmount") or str(row.trans_amount),
        "Currency": payload.get("Currency") or row.currency,
        "TransTime": payload.get("TransTime") or row.trans_time,
    }
    if reference:
        event["provider_reference"] = reference
    return event


def transaction_record(row: Transaction) -> Dict[str, Any]:
    payload = row.raw_payload if isinstance(row.raw_payload, Mapping) else {}
    record: Dict[str, Any] = {
        "internal_ref": row.provider_transaction_id or row.trans_id,
        "amount": str(row.trans_amount),
        "currency": row.currency,
        "timestamp": row.trans_time or row.created_at.isoformat(),
        "phone_number": row.msisdn,
        "status": row.status,
    }
    reference = _provider_reference(payload)
    if reference:
        record["reference"] = reference
    for field, aliases in {
        "invoice_id": ("invoice_id", "InvoiceID", "invoice"),
        "debtor_name": ("debtor_name", "customer_name", "TransName", "sender_name"),
    }.items():
        value = next(
            (
                payload.get(alias)
                for alias in aliases
                if isinstance(payload.get(alias), (str, int))
                and not isinstance(payload.get(alias), bool)
                and 0 < len(str(payload.get(alias)).strip()) <= 256
            ),
            None,
        )
        if value is not None:
            record[field] = str(value).strip()
    return record


def evaluate_configuration_test(
    configuration: Mapping[str, Any],
    primary_transactions: Iterable[Transaction] = (),
    comparison_transactions: Iterable[Transaction] = (),
    *,
    source_transactions: Optional[Mapping[str, Iterable[Transaction]]] = None,
) -> Dict[str, Any]:
    workflows = configuration.get("workflows") or [{
        "method": configuration["method"],
        "primary_source_id": configuration["primary_source_id"],
        "comparison_source_id": configuration["comparison_source_id"],
    }]
    if source_transactions is None:
        source_transactions = {
            configuration["primary_source_id"]: primary_transactions,
            configuration["comparison_source_id"]: comparison_transactions,
        }

    source_streams = configuration.get("source_streams")
    workflow_results = []
    for workflow in workflows:
        primary_source_id = workflow["primary_source_id"]
        comparison_source_id = workflow["comparison_source_id"]
        primary_rows = list(source_transactions.get(primary_source_id, ()))
        comparison_rows = list(source_transactions.get(comparison_source_id, ()))
        if isinstance(source_streams, Mapping):
            primary_rows = _filter_streams(
                primary_rows,
                source_streams.get(primary_source_id),
            )
            comparison_rows = _filter_streams(
                comparison_rows,
                source_streams.get(comparison_source_id),
            )

        results = []
        records_tested = min(len(primary_rows), 100) if comparison_rows else 0
        if primary_rows and comparison_rows:
            engine = ReconciliationEngine(
                tolerance_percent=Decimal("0"),
                amount_tolerance=Decimal(str(configuration["amount_tolerance"])),
                window_seconds=int(configuration["time_window_minutes"]) * 60,
                time_zone=str(configuration["time_zone"]),
            )
            outcomes = engine.reconcile_batch(
                [transaction_event(row) for row in primary_rows[:100]],
                [transaction_record(row) for row in comparison_rows[:500]],
            )
            results = outcomes["results"]
        matched_records = sum(
            outcome["result"]["status"] in {"MATCHED", "PARTIAL"}
            for outcome in results
        )
        workflow_results.append({
            "method": workflow["method"],
            "primary_source_id": primary_source_id,
            "comparison_source_id": comparison_source_id,
            "status": "passed" if matched_records else "failed",
            "primary_records": len(primary_rows),
            "comparison_records": len(comparison_rows),
            "records_tested": records_tested,
            "matched_records": matched_records,
        })

    aggregate = {
        "status": "passed" if all(item["status"] == "passed" for item in workflow_results) else "failed",
        "primary_records": sum(item["primary_records"] for item in workflow_results),
        "comparison_records": sum(item["comparison_records"] for item in workflow_results),
        "records_tested": sum(item["records_tested"] for item in workflow_results),
        "matched_records": sum(item["matched_records"] for item in workflow_results),
    }
    if len(workflow_results) > 1:
        aggregate["workflow_results"] = workflow_results
    return aggregate


def _filter_streams(
    rows: List[Transaction],
    selected_streams: Optional[Iterable[str]],
) -> List[Transaction]:
    if selected_streams is None:
        return rows
    selected = set(selected_streams)
    return [row for row in rows if transaction_stream(row.raw_payload) in selected]


def filter_transactions_by_stream(
    rows: Iterable[Transaction],
    selected_streams: Optional[Iterable[str]],
) -> List[Transaction]:
    """Return only stored records belonging to the requested financial streams."""
    return _filter_streams(list(rows), selected_streams)


def transaction_stream(payload: Any) -> str:
    """Classify an event payload using the stream fields accepted by the API."""
    payload = payload if isinstance(payload, Mapping) else {}
    raw_type = next((
        payload.get(key)
        for key in ("stream", "transaction_type", "record_type", "event_type", "type")
        if isinstance(payload.get(key), str) and payload.get(key).strip()
    ), "")
    normalized = str(raw_type).strip().lower().replace("-", "_").replace(" ", "_")
    if any(token in normalized for token in ("refund", "reversal")):
        return "refunds"
    if any(token in normalized for token in ("settlement", "payout")):
        return "settlements"
    if any(token in normalized for token in ("adjust", "fee", "commission")):
        return "adjustments"
    return "payments"


def _provider_reference(payload: Mapping[str, Any]) -> str:
    return str(
        payload.get("provider_reference")
        or payload.get("BillRefNumber")
        or payload.get("reference")
        or payload.get("Reference")
        or ""
    ).strip()
