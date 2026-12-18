"""Private, read-only projections of approved Core production payment evidence."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
import hashlib
import hmac
import json
import logging
import os
import re
import uuid

from flask import Blueprint, jsonify, request
import sqlalchemy as sa

from pesaguard_backend_pipeline.workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord
from pesaguard_backend_pipeline.models import (
    DeveloperSettlementEvidence, Discrepancy, ExpectedPaymentAllocation, MpesaCallbackInboxEvent,
    Organization, ReconciliationMatch, TenantRecord, Transaction,
)

logger = logging.getLogger(__name__)
PREFIX = "/internal/v1/developer-finance"
DATASETS = frozenset({"availability", "reconciliation", "three-way-match", "exceptions"})
TOKEN = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
BINDINGS_ENV = "PESAGUARD_CORE_FINANCE_READ_BINDINGS_JSON"


@dataclass(frozen=True)
class Binding:
    tenant: str
    organization: str
    digest: str


def is_finance_bridge_path(path: str) -> bool:
    return any(path == f"{PREFIX}/{dataset}" for dataset in DATASETS)


def _strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _bindings(raw: str) -> dict[str, Binding]:
    if len(raw) > 65536:
        raise ValueError("Oversized configuration")
    obj = json.loads(raw, object_pairs_hook=_strict_pairs)
    if not isinstance(obj, dict) or len(obj) > 250:
        raise ValueError("Invalid configuration")
    result, digests, scopes = {}, set(), set()
    for developer_org, row in obj.items():
        if (
            str(uuid.UUID(developer_org)) != developer_org
            or not isinstance(row, dict)
            or set(row) != {"tenant_id", "core_organization_id", "token_sha256"}
            or any(not isinstance(value, str) for value in row.values())
            or not IDENTIFIER.fullmatch(row["tenant_id"])
            or row["tenant_id"].lower() == "default"
            or not IDENTIFIER.fullmatch(row["core_organization_id"])
            or not TOKEN.fullmatch(row["token_sha256"])
        ):
            raise ValueError("Invalid binding")
        item = Binding(row["tenant_id"], row["core_organization_id"], row["token_sha256"])
        scope = (item.tenant, item.organization)
        if item.digest in digests or scope in scopes:
            raise ValueError("Duplicate binding")
        digests.add(item.digest)
        scopes.add(scope)
        result[developer_org] = item
    return result


def active_scope(session, tenant: str, organization: str) -> bool:
    return session.scalar(
        sa.select(Organization.id).join(TenantRecord, TenantRecord.tenant_id == Organization.tenant_id)
        .where(Organization.id == organization, Organization.tenant_id == tenant,
               Organization.status == "active", TenantRecord.status == "active")
    ) is not None


def production_payment():
    """Require the source transaction and processed C2B inbox to match by full scope."""
    inbox = MpesaCallbackInboxEvent
    return sa.and_(
        Transaction.provider == "mpesa",
        Transaction.lifecycle_stage.notin_(("DELETED", "QUARANTINED")),
        sa.exists(sa.select(inbox.id).where(
            inbox.tenant_id == Transaction.tenant_id,
            inbox.organization_id == Transaction.organization_id,
            inbox.integration_id == Transaction.provider_account_id,
            inbox.provider_transaction_id == Transaction.provider_transaction_id,
            inbox.environment == "production", inbox.status == "processed",
            inbox.attempt_count > 0, inbox.processed_at >= inbox.received_at,
        )),
    )


def _transaction_scope(tenant, organization):
    return (Transaction.tenant_id == tenant, Transaction.organization_id == organization, production_payment())


def _iso(value):
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


def _three_way(row):
    provider, ledger, settlement = row[4:7]
    return {
        "id": row.id, "reference": row.reference, "status": "MATCHED" if provider == ledger == settlement else "MISMATCH",
        "currency": row.currency, "providerAmount": str(provider), "ledgerAmount": str(ledger),
        "settlementAmount": str(settlement), "providerLedgerDelta": str(provider - ledger),
        "providerSettlementDelta": str(provider - settlement), "asOf": _iso(row.as_of),
    }


def projected_page(session, dataset, binding, limit, offset):
    tr, rm, exc = Transaction, ReconciliationMatch, Discrepancy
    ev, allocation = DeveloperSettlementEvidence, ExpectedPaymentAllocation
    scope = _transaction_scope(binding.tenant, binding.organization)
    if dataset == "reconciliation":
        statement = sa.select(rm.id, tr.trans_id, rm.status, rm.match_timestamp, rm.match_score).select_from(tr).join(
            rm, sa.and_(rm.transaction_record_id == tr.id, rm.tenant_id == tr.tenant_id),
        ).order_by(rm.match_timestamp.desc(), rm.id.desc())
        def serialize(row):
            return {"id": row.id, "reference": row.trans_id, "status": row.status,
                    "matchedAt": _iso(row.match_timestamp), "score": str(row.match_score)}
    elif dataset == "exceptions":
        columns = (exc.id, exc.status, exc.severity, exc.anomaly_type, exc.detected_at)
        transactions = sa.select(*columns, tr.trans_id.label("reference")).select_from(tr).join(
            exc, sa.and_(exc.tenant_id == tr.tenant_id, exc.source_type == "transaction", exc.source_transaction_id == tr.id),
        ).where(*scope)
        item, run = ReconciliationBatchRunItem, TenantWorkflowRecord
        membership = (item.tenant_id == run.tenant_id, item.run_id == run.id)
        item_scope = sa.select(item.id).select_from(item).join(
            tr, sa.and_(tr.id == item.transaction_id, tr.tenant_id == item.tenant_id),
        ).where(*membership).correlate(run)
        run_only = sa.select(*columns, run.id.label("reference")).select_from(run).join(
            exc, sa.and_(exc.tenant_id == run.tenant_id, exc.source_type == "reconciliation",
                         exc.source_reconciliation_run_id == run.id),
        ).where(
            run.tenant_id == binding.tenant, run.organization_id == binding.organization,
            run.domain == "reconciliation_run",
            item_scope.where(*scope).exists(),
            ~item_scope.where(~sa.and_(*scope)).exists(),
        )
        queue = transactions.union_all(run_only).subquery()
        statement = sa.select(queue).order_by(queue.c.detected_at.desc(), queue.c.id.desc())
        scope = ()
        def serialize(row):
            return {"id": row.id, "reference": row.reference, "status": row.status, "severity": row.severity,
                    "type": row.anomaly_type, "detectedAt": _iso(row.detected_at)}
    else:
        statement = sa.select(
            ev.id, tr.trans_id.label("reference"), ev.currency, ev.settled_at.label("as_of"),
            tr.trans_amount, allocation.allocated_amount, ev.settlement_amount,
        ).select_from(tr).join(ev, sa.and_(
            ev.tenant_id == tr.tenant_id, ev.organization_id == tr.organization_id,
            ev.transaction_id == tr.id, ev.currency == tr.currency,
        )).join(allocation, sa.and_(
            allocation.tenant_id == tr.tenant_id, allocation.organization_id == tr.organization_id,
            allocation.transaction_id == tr.id, allocation.currency == tr.currency,
        )).order_by(ev.settled_at.desc(), ev.id.desc())
        serialize = _three_way
    rows = session.execute(statement.where(*scope)
                           .offset(offset).limit(limit + 1)).all()
    return {"items": [serialize(row) for row in rows[:limit]],
            "limit": limit, "offset": offset, "hasMore": len(rows) > limit}


def create_finance_blueprint(session_factory):
    bridge = Blueprint("developer_finance_bridge", __name__)

    @bridge.after_request
    def private_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @bridge.get(f"{PREFIX}/<dataset>")
    def finance_read(dataset):
        if dataset not in DATASETS:
            return jsonify(error="not_found"), 404
        base_fields = {"tenant_id", "organization_id"}
        required = base_fields if dataset == "availability" else base_fields | {"limit", "offset"}
        if (set(request.args) != required or any(len(request.args.getlist(key)) != 1 for key in required)
                or request.headers.get("X-API-Key") or request.content_length):
            return jsonify(error="invalid_request"), 400
        parts = request.headers.get("Authorization", "").split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not TOKEN.fullmatch(parts[1]):
            return jsonify(error="not_found"), 404
        try:
            bindings = _bindings(os.environ.get(BINDINGS_ENV, "{}"))
        except (ValueError, TypeError, RecursionError):
            logger.error("Developer Finance bindings are invalid")
            return jsonify(error="finance_unavailable"), 503
        binding = bindings.get(request.args["organization_id"])
        supplied_digest = hashlib.sha256(parts[1].encode("ascii")).hexdigest()
        valid_token = hmac.compare_digest(binding.digest if binding else "0" * 64, supplied_digest)
        if not valid_token or not binding or binding.tenant != request.args["tenant_id"]:
            return jsonify(error="not_found"), 404
        if dataset != "availability":
            limit_raw, offset_raw = request.args["limit"], request.args["offset"]
            if not re.fullmatch(r"[0-9]{1,4}", limit_raw) or not re.fullmatch(r"[0-9]{1,5}", offset_raw):
                return jsonify(error="invalid_pagination"), 400
            limit, offset = int(limit_raw), int(offset_raw)
            if not (1 <= limit <= 1000 and 0 <= offset <= 10000):
                return jsonify(error="invalid_pagination"), 400
        try:
            with session_factory() as session:
                if session.get_bind().dialect.name == "postgresql":
                    session.execute(sa.text("SET TRANSACTION READ ONLY"))
                    session.execute(sa.text("SET LOCAL statement_timeout = '2500ms'"))
                if not active_scope(session, binding.tenant, binding.organization):
                    return jsonify(error="not_found"), 404
                if dataset == "availability":
                    return jsonify(available=True)
                return jsonify(projected_page(session, dataset, binding, limit, offset))
        except sa.exc.SQLAlchemyError as exc:
            logger.warning("Developer Finance read failed (%s)", type(exc).__name__)
            return jsonify(error="finance_unavailable"), 503

    return bridge
