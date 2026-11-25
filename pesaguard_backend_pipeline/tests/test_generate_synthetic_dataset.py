from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import (
    Base,
    Discrepancy,
    ExpectedLedgerEntry,
    ImportJob,
    InternalRecord,
    ReconciliationMatch,
    Transaction,
)
from operations.generate_synthetic_dataset import (
    TENANT_ID,
    build_dataset,
)


def test_synthetic_dataset_is_tenant_scoped_and_complete(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'synthetic.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    build_dataset(factory)

    with factory() as session:
        assert session.query(Transaction).filter_by(tenant_id=TENANT_ID).count() == 50
        assert session.query(InternalRecord).filter_by(tenant_id=TENANT_ID).count() == 50
        assert session.query(ExpectedLedgerEntry).filter_by(tenant_id=TENANT_ID).count() == 50
        assert session.query(ReconciliationMatch).filter_by(tenant_id=TENANT_ID).count() == 36
        assert session.query(Discrepancy).filter_by(tenant_id=TENANT_ID).count() == 6
        assert session.query(ImportJob).filter_by(
            tenant_id=TENANT_ID,
            source="expected_ledger",
        ).count() == 1
        assert session.query(Transaction).filter(
            Transaction.tenant_id != TENANT_ID
        ).count() == 0
    engine.dispose()
