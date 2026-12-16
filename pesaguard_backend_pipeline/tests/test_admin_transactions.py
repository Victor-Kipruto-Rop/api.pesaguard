from decimal import Decimal

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import Base, Organization, Transaction, TransactionEvent
from pesaguard.modules.platform_admin.transactions import channel_expression, transaction_detail


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(Organization(id="org", tenant_id="tenant", name="Business", slug="business"))
        session.flush()
        for index, evidence in enumerate(({"service_code": "C2B"}, {"TransactionType": "STK_PUSH"}, {"TransactionType": "CustomerPayBillOnline"}, {"raw_payload": {"TransactionType": "B2B"}})):
            session.add(Transaction(id=f"tx-{index}", tenant_id="tenant", organization_id="org", provider_account_id="account", trans_id=f"REF-{index}", trans_amount=Decimal("1250.25"), currency="KES", msisdn="PRIVATE_PHONE", business_short_code="123456", trans_time="20261207120000", raw_payload={**evidence, "secret": "PRIVATE_PAYLOAD"}))
        session.flush()
        session.add(TransactionEvent(id="event", tenant_id="tenant", transaction_id="tx-0", trans_id="REF-0", event_key="key", event_type="received", to_state="RECEIVED", actor="system", details={"secret": "PRIVATE_DETAILS"}))
        session.commit()
        yield session
    engine.dispose()


def test_channel_filters_preserve_ambiguous_records(db):
    channel = channel_expression()
    rows = dict(db.query(Transaction.id, channel).all())
    assert rows == {"tx-0": "C2B", "tx-1": "STK_PUSH", "tx-2": "UNCLASSIFIED", "tx-3": "B2B"}
    assert [r.id for r in db.query(Transaction).filter(channel == "C2B").all()] == ["tx-0"]


def test_detail_preserves_money_and_excludes_private_source_data(db):
    result = transaction_detail(db, "tx-0")
    assert result["amount"] == "1250.25"
    assert result["events"][0]["event_type"] == "received"
    assert result["ingested_at"].endswith("+00:00")
    assert "PRIVATE" not in str(result)
    assert transaction_detail(db, "tx-1")["events"] == []
    with pytest.raises(HTTPException) as missing:
        transaction_detail(db, "missing")
    assert missing.value.status_code == 404
