"""Platform transaction queries with exact amounts and explicit channel evidence."""
from datetime import UTC

from fastapi import HTTPException
from sqlalchemy import case, func

from pesaguard_backend_pipeline.models import Transaction, TransactionEvent

CHANNEL_ALIASES = {
    "C2B": ("C2B", "PAYBILL", "BUYGOODS", "CUSTOMERBUYGOODS"),
    "B2C": ("B2C", "BUSINESSPAYMENT", "SALARYPAYMENT", "PROMOTIONPAYMENT"),
    "B2B": ("B2B", "BUSINESSTOBUSINESS"),
    "STK_PUSH": ("STK_PUSH", "STKPUSH"),
    "REVERSAL": ("REVERSAL", "TRANSACTIONREVERSAL"),
}


def channel_expression():
    value = func.upper(func.trim(func.coalesce(
        Transaction.raw_payload["service_code"].as_string(),
        Transaction.raw_payload["channel"].as_string(),
        Transaction.raw_payload["TransactionType"].as_string(),
        Transaction.raw_payload["raw_payload"]["TransactionType"].as_string(),
        "",
    )))
    return case(*[(value.in_(aliases), channel) for channel, aliases in CHANNEL_ALIASES.items()], else_="UNCLASSIFIED")


def utc(value):
    return value.replace(tzinfo=UTC).isoformat() if value and value.tzinfo is None else value.astimezone(UTC).isoformat() if value else None


def transaction_detail(session, transaction_id):
    row = session.get(Transaction, transaction_id)
    if row is None:
        raise HTTPException(404, detail={"error": "transaction_not_found"})
    # The platform permission authorizes selection; all child reads use persisted tenant scope.
    events = session.query(TransactionEvent).filter_by(tenant_id=row.tenant_id, transaction_id=row.id).order_by(
        TransactionEvent.created_at.desc(), TransactionEvent.id.desc()).limit(100).all()
    channel = session.query(channel_expression()).filter(Transaction.id == row.id).scalar()
    return {
        "id": row.id, "reference": row.trans_id, "provider_reference": row.provider_transaction_id,
        "tenant_id": row.tenant_id, "organization_id": row.organization_id,
        "source": row.provider, "channel": channel, "amount": str(row.trans_amount), "currency": row.currency,
        "status": row.status, "lifecycle_stage": row.lifecycle_stage,
        "ingested_at": utc(row.created_at), "version": row.version,
        "events": [{"id": e.id, "event_type": e.event_type, "from_state": e.from_state,
                    "to_state": e.to_state, "created_at": utc(e.created_at)} for e in events],
        "history_limit": 100,
    }
