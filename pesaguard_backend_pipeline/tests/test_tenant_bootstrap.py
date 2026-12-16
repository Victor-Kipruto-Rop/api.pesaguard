import re

import pytest

from app_4_advanced_features import SessionLocal
from models import TenantRecord
from pesaguard.modules.identity import tenant_bootstrap


def test_new_tenant_ids_are_six_digit_and_retry_collisions(monkeypatch):
    session = SessionLocal()
    try:
        session.add(
            TenantRecord(
                tenant_id="TD000123",
                platform_id="tenant-bootstrap-test",
                name="Existing tenant",
                slug="existing-tenant",
            )
        )
        session.flush()

        candidates = iter((123, 456))

        def fake_randbelow(limit):
            assert limit == 1_000_000
            return next(candidates)

        monkeypatch.setattr(tenant_bootstrap.secrets, "randbelow", fake_randbelow)
        tenant_id = tenant_bootstrap.new_account_tenant_id(session)

        assert tenant_id == "TD000456"
        assert re.fullmatch(r"TD\d{6}", tenant_id)

        monkeypatch.setattr(tenant_bootstrap.secrets, "randbelow", lambda _limit: 123)
        with pytest.raises(RuntimeError, match="unique tenant ID"):
            tenant_bootstrap.new_account_tenant_id(session)
    finally:
        session.rollback()
        session.close()
