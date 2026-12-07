from __future__ import annotations

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.models import (
    Base, MpesaCallbackEndpoint, MpesaIntegration, MpesaServiceConfiguration,
    Organization, PaymentProvider,
)
from pesaguard.modules.audit.action_audit import ActionAuditEntry
from pesaguard.modules.platform_admin.mpesa import inventory, set_c2b_state
from pesaguard.modules.platform_admin.api import admin_mpesa_c2b


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    for suffix, environment in (("a", "sandbox"), ("b", "production")):
        session.add(Organization(id=f"org-{suffix}", tenant_id=f"tenant-{suffix}", name=f"Business {suffix}", slug=f"business-{suffix}", status="active"))
        session.add(PaymentProvider(id=f"provider-{suffix}", organization_id=f"org-{suffix}", tenant_id=f"tenant-{suffix}", name="M-Pesa", provider_type="mpesa",
                                    credentials={"consumer_key": {"ciphertext": "SECRET_SENTINEL"}}, health_details={"error": "RAW_PROVIDER_ERROR"}))
        session.flush()
        session.add(MpesaIntegration(id=f"integration-{suffix}", organization_id=f"org-{suffix}", tenant_id=f"tenant-{suffix}", provider_id=f"provider-{suffix}",
                                    environment=environment, account_type="PAYBILL", shortcode="123456"))
        session.flush()
        session.add(MpesaServiceConfiguration(id=f"service-{suffix}", integration_id=f"integration-{suffix}", organization_id=f"org-{suffix}", tenant_id=f"tenant-{suffix}", service_code="C2B",
                                             requirement_status="DETECTED", configuration_status="CONFIGURED", authorization_status="VERIFIED", verification_status="VERIFIED"))
        session.add(MpesaCallbackEndpoint(id=f"callback-{suffix}", integration_id=f"integration-{suffix}", organization_id=f"org-{suffix}", tenant_id=f"tenant-{suffix}", service_code="C2B", callback_type="confirmation", callback_url="https://example.com/SECRET_CALLBACK_TOKEN"))
    session.commit()
    yield session
    session.close()
    engine.dispose()


def test_inventory_filters_and_never_serializes_secrets(db):
    result = inventory(db, search="Business b", environment="production", limit=25, offset=0)
    assert result["total"] == 1
    row = result["items"][0]
    assert row["tenant_id"] == "tenant-b"
    assert row["shortcode_masked"] == "••••56"
    assert row["credentials"] == {"consumer_key": True, "consumer_secret": False, "callback_secret": False}
    assert row["callbacks"][0]["id"] == "callback-b"
    assert "SECRET" not in str(result) and "RAW_PROVIDER_ERROR" not in str(result)
    assert "123456" not in str(result)
    assert inventory(db, search="", environment="sandbox", limit=1, offset=1)["items"] == []


def update(db, **overrides):
    args = dict(integration_id="integration-a", actor_id="admin", enabled=True,
                reason="Verified service before enabling", idempotency_key="admin-mpesa-test-001")
    args.update(overrides)
    return set_c2b_state(db, **args)


def test_c2b_action_is_scoped_audited_and_replay_safe(db):
    assert update(db)["enabled"] is True
    assert update(db)["replayed"] is True
    assert db.query(ActionAuditEntry).count() == 1
    assert db.get(MpesaServiceConfiguration, "service-a").enabled is True
    assert db.get(MpesaServiceConfiguration, "service-b").enabled is False
    audit = db.query(ActionAuditEntry).one()
    assert audit.tenant_id == "tenant-a" and audit.actor_id == "admin"
    with pytest.raises(HTTPException) as conflict:
        update(db, enabled=False)
    assert conflict.value.status_code == 409
    # Replaying an old enable request must not undo a later disable.
    update(db, enabled=False, idempotency_key="admin-mpesa-test-002")
    assert update(db)["replayed"] is True
    assert db.get(MpesaServiceConfiguration, "service-a").enabled is False


def test_enable_requires_verified_configuration_and_missing_target_is_404(db):
    db.get(MpesaServiceConfiguration, "service-a").authorization_status = "ACTION_REQUIRED"
    db.commit()
    with pytest.raises(HTTPException) as unverified:
        update(db)
    assert unverified.value.status_code == 409
    assert db.query(ActionAuditEntry).count() == 0
    with pytest.raises(HTTPException) as missing:
        update(db, integration_id="missing")
    assert missing.value.status_code == 404


@pytest.mark.parametrize("payload", [
    {"enabled": "false", "reason": "Valid action reason"},
    {"enabled": True, "reason": "short"},
    {"enabled": True, "reason": "Valid action reason", "tenant_id": "tenant-b"},
])
def test_mutation_boundary_rejects_malformed_and_client_supplied_scope(db, payload):
    with pytest.raises(HTTPException) as invalid:
        admin_mpesa_c2b(payload, object(), db, Response(), "integration-a", "valid-test-key")
    assert invalid.value.status_code == 400
    assert db.query(ActionAuditEntry).count() == 0


def test_c2b_change_rolls_back_if_audit_persistence_fails(db, monkeypatch):
    from types import SimpleNamespace
    from pesaguard.modules.platform_admin import mpesa

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit unavailable")
    monkeypatch.setattr(mpesa, "persist_audit_event", unavailable)
    with pytest.raises(RuntimeError):
        admin_mpesa_c2b({"enabled": True, "reason": "Verified service before enabling"},
                       SimpleNamespace(user_id="admin"), db, Response(),
                       "integration-a", "atomic-action-001")
    assert db.get(MpesaServiceConfiguration, "service-a").enabled is False
    assert db.query(ActionAuditEntry).count() == 0
