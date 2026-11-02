from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import pesaguard_backend_pipeline.communications.models  # noqa: F401
from pesaguard_backend_pipeline.analytics.growth_snapshots import (
    build_tenant_growth_snapshot,
)
from pesaguard_backend_pipeline.models import (
    Base,
    ReconciliationMatch,
    TenantRecord,
    Transaction,
    UserIdentity,
)


def _session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_growth_snapshot_uses_only_tenant_records_and_verified_owner():
    session = _session()
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    tenant = TenantRecord(
        tenant_id="tenant-a",
        platform_id="platform",
        name="Tenant A",
        slug="tenant-a",
        owner_user_id="owner-a",
        status="active",
        created_at=now - timedelta(days=400),
        updated_at=now,
    )
    owner = UserIdentity(
        user_id="owner-a",
        tenant_id="tenant-a",
        external_id="owner-a",
        email="owner@example.test",
        email_verified=True,
        status="ACTIVE",
        created_at=now - timedelta(days=400),
        last_activity_at=now - timedelta(days=2),
    )
    other_tenant = TenantRecord(
        tenant_id="tenant-b",
        platform_id="platform",
        name="Tenant B",
        slug="tenant-b",
        owner_user_id="owner-b",
        status="active",
        created_at=now - timedelta(days=500),
        updated_at=now,
    )
    transaction = Transaction(
        id="txn-a",
        trans_id="receipt-a",
        tenant_id="tenant-a",
        provider_account_id="account-a",
        provider="mpesa",
        provider_transaction_id="receipt-a",
        trans_amount=100,
        currency="KES",
        msisdn="+254700000001",
        business_short_code="123456",
        trans_time="20261026080000",
        raw_payload={},
        status="RECONCILED",
        created_at=now - timedelta(days=3),
    )
    match = ReconciliationMatch(
        id="match-a",
        tenant_id="tenant-a",
        transaction_id="txn-a",
        match_score=1,
        match_timestamp=now - timedelta(days=3),
        engine_version="test",
        status="MATCHED",
        processing_latency_ms=1,
        created_at=now - timedelta(days=3),
    )
    foreign_transaction = Transaction(
        id="txn-b",
        trans_id="receipt-b",
        tenant_id="tenant-b",
        provider_account_id="account-b",
        provider="mpesa",
        provider_transaction_id="receipt-b",
        trans_amount=100,
        currency="KES",
        msisdn="+254700000002",
        business_short_code="123456",
        trans_time="20261026080000",
        raw_payload={},
        status="RECONCILED",
        created_at=now,
    )
    session.add_all([tenant, owner, other_tenant, transaction, match, foreign_transaction])
    session.commit()

    snapshot, recipient = build_tenant_growth_snapshot(
        session,
        tenant_id="tenant-a",
        as_of=now,
    )

    assert recipient == "owner@example.test"
    assert snapshot["tenant_id"] == "tenant-a"
    assert snapshot["workspace_id"] == "tenant-a"
    assert snapshot["reconciled_transaction_count"] == 1
    assert snapshot["previous_reconciled_transaction_count"] == 1
    assert "first_reconciliation_source_count" not in snapshot
    assert "feature_propensity" not in snapshot
    assert "advanced_feature_adopted" not in snapshot
    assert all(event["id"] == "owner-a" for event in snapshot["events"])
    session.close()


def test_growth_snapshot_does_not_resolve_unverified_or_missing_owner():
    session = _session()
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    session.add(
        TenantRecord(
            tenant_id="tenant-a",
            platform_id="platform",
            name="Tenant A",
            slug="tenant-a",
            owner_user_id="owner-a",
            status="active",
            created_at=now - timedelta(days=2),
            updated_at=now,
        )
    )
    session.add(
        UserIdentity(
            user_id="owner-a",
            tenant_id="tenant-a",
            external_id="owner-a",
            email="owner@example.test",
            email_verified=False,
            status="ACTIVE",
            created_at=now - timedelta(days=2),
        )
    )
    session.commit()

    snapshot, recipient = build_tenant_growth_snapshot(
        session,
        tenant_id="tenant-a",
        as_of=now,
    )

    assert recipient is None
    assert snapshot["events"] == []
    session.close()
