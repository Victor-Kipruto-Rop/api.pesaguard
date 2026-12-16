"""Verify real monitoring decisions without sending requests or working on customer data."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.payment_status_evidence import read_payment_evidence
from pesaguard_backend_pipeline.reconciliation_status_evidence import read_reconciliation_evidence
from pesaguard_backend_pipeline.status_dashboard_evidence import (
    record_auth_failure, record_dashboard_response, read_dashboard_evidence,
)
from pesaguard_backend_pipeline.public_status import _monitor_measurements

NOW = datetime(2026, 12, 16, 12, 30, tzinfo=timezone.utc)


class MemoryRedis:
    data = None
    def __init__(self):
        self.data = {}
    def set(self, key, value, *, ex, nx):
        assert ex == 300 and nx is True
        if key in self.data:
            return False
        self.data[key] = value
        return True
    def mget(self, keys):
        return [self.data.get(key) for key in keys]


@pytest.fixture
def db():
    engine = sa.create_engine("sqlite://")
    meta = sa.MetaData()
    inbox = sa.Table("mpesa_callback_inbox_events", meta, sa.Column("attempt_count", sa.Integer),
        *[sa.Column(key, sa.String) for key in ("environment","organization_id","integration_id","status")],
        *[sa.Column(key, sa.DateTime(timezone=True)) for key in
          ("received_at","processed_at","available_at","lease_expires_at")])
    workflow = sa.Table("tenant_workflow_records", meta, sa.Column("payload", sa.JSON),
        *[sa.Column(key, sa.String) for key in ("domain","status","organization_id","created_by","updated_by")],
        *[sa.Column(key, sa.DateTime(timezone=True)) for key in ("created_at","updated_at")])
    meta.create_all(engine)
    with engine.begin() as conn:
        yield conn, inbox, workflow, sessionmaker(bind=conn)
    engine.dispose()


def test_dashboard_requires_real_success_and_stores_no_identity():
    store = MemoryRedis()
    person = SimpleNamespace(principal_type="user",session_id="secret-session",user_id="secret-user",
                             tenant_id="secret-tenant",organization_id="secret-org",onboarding_completed=True)
    args = dict(environment="production", method="GET", endpoint="tenant_dashboard_overview",
                origin="https://app.pesaguard.co.ke", status_code=200, is_json=True, principal=person,
                client=store, now=NOW.timestamp())
    for bad in ({"status_code": 403}, {"origin":"https://other.invalid"}, {"principal":None},
                {"endpoint":"login"}, {"method":"OPTIONS"}, {"environment":"test"}):
        assert not record_dashboard_response(**(args | bad))
    assert record_dashboard_response(**args)
    evidence = read_dashboard_evidence(environment="production", client=store, now=NOW)
    assert evidence["authentication-access"]["source"]=="production-authenticated-session"
    assert "secret-" not in repr(store.data)+repr(evidence)
    assert not read_dashboard_evidence(environment="production", client=store, now=NOW+timedelta(minutes=5))


def test_auth_server_failure_degrades_until_later_authenticated_access():
    store = MemoryRedis()
    args = dict(environment="production", path="/auth/login", method="POST",
                status_code=503, client=store, now=NOW.timestamp())
    for bad in ({"status_code": 401}, {"path": "/auth/register"},
                {"environment": "staging"}, {"method": "GET"}):
        assert not record_auth_failure(**(args | bad))
    assert record_auth_failure(**args)
    failed = read_dashboard_evidence(environment="production", client=store, now=NOW)
    assert failed["authentication-access"]["status"] == "degraded"
    assert failed["authentication-access"]["source"] == "production-auth-response"
    person = SimpleNamespace(principal_type="user", session_id="secret-session", user_id="secret-user",
                             tenant_id="secret-tenant", organization_id="secret-org",
                             onboarding_completed=True)
    assert record_dashboard_response(environment="production", method="GET", endpoint="tenant_dashboard_overview",
        origin="https://app.pesaguard.co.ke", status_code=200, is_json=True, principal=person,
        client=store, now=NOW.timestamp()+60)
    recovered = read_dashboard_evidence(environment="production", client=store,
                                        now=NOW+timedelta(seconds=60))
    assert recovered["authentication-access"]["status"] == "operational"
    assert "secret-" not in repr(store.data)+repr(failed)+repr(recovered)


def test_authentic_intake_does_not_prove_background_processing(db):
    connection, inbox, _, factory = db
    record={"environment":"production","organization_id":"org","integration_id":"active",
            "received_at":NOW-timedelta(seconds=10),"available_at":NOW-timedelta(seconds=10),
            "status":"pending","attempt_count":0}
    connection.execute(inbox.insert().values(**record))
    observed = read_payment_evidence(factory, environment="production", now=NOW)
    assert observed == {}
    connection.execute(inbox.update().values(status="processed",attempt_count=1,processed_at=NOW))
    observed = read_payment_evidence(factory, environment="production", now=NOW)
    assert len(observed)==4 and all(row["status"]=="operational" for row in observed.values())
    assert "active" not in repr(observed) and "org" not in repr(observed)
    assert not read_payment_evidence(factory, environment="production", now=NOW+timedelta(minutes=5))
    connection.execute(inbox.update().values(environment="sandbox"))
    assert not read_payment_evidence(factory, environment="production", now=NOW)


def test_pending_and_dead_letter_payment_work_cannot_look_operational(db):
    connection, inbox, _, factory = db
    base = {"environment": "production", "organization_id": "org", "integration_id": "active"}
    connection.execute(inbox.insert().values(**base, status="processed", attempt_count=1,
        received_at=NOW-timedelta(seconds=50), processed_at=NOW-timedelta(seconds=20)))
    connection.execute(inbox.insert().values(**base, status="pending", attempt_count=0,
        received_at=NOW-timedelta(seconds=10), available_at=NOW-timedelta(seconds=10)))
    assert read_payment_evidence(factory, environment="production", now=NOW) == {}
    connection.execute(inbox.update().where(inbox.c.status=="pending").values(status="dead_letter"))
    result = read_payment_evidence(factory, environment="production", now=NOW)
    assert set(result) == {"webhooks", "transaction-ingestion", "transaction-processing", "background-processing"}
    assert {row["status"] for row in result.values()} == {"degraded"}


def test_recent_payment_success_cannot_erase_worker_failure_or_missing_heartbeat(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    now = datetime.now(timezone.utc)
    evidence = {"webhooks": {
        "id": "webhooks", "status": "operational", "verified": True,
        "source": "production-payment-receipt", "environment": "production",
        "observedAt": now.isoformat(), "validUntil": (now+timedelta(seconds=90)).isoformat(),
    }}
    service = {"id": "webhooks", "status": "degraded", "evidenceSource": "webhook-progress",
               "observedAt": now.isoformat(), "lastSeenAt": now.isoformat()}
    measured = _monitor_measurements({"services": [service]}, functional_evidence=evidence)
    webhook = next(item for item in measured if item["id"] == "webhooks")
    assert webhook["status"] == "degraded"
    service["status"] = "unknown"
    service.pop("lastSeenAt")
    measured = _monitor_measurements({"services": [service]}, functional_evidence=evidence)
    webhook = next(item for item in measured if item["id"] == "webhooks")
    assert webhook["status"] == "unknown"


def test_payment_backlog_is_degraded_not_operational(db):
    connection, inbox, _, factory = db
    connection.execute(inbox.insert().values(environment="production", organization_id="org",
        integration_id="active", received_at=NOW-timedelta(minutes=6),
        available_at=NOW-timedelta(minutes=6), status="retrying", attempt_count=1))
    out=read_payment_evidence(factory, environment="production", now=NOW)
    assert out["transaction-processing"]["status"]=="degraded"
    assert out["background-processing"]["verified"] is True
    assert out["webhooks"]["status"] == "degraded"


def _run(db, state, age=30, actor="workflow_scheduler", count=2, scope="private-org"):
    connection, _, workflow, _ = db
    at=NOW-timedelta(seconds=age)
    connection.execute(workflow.insert().values(domain="reconciliation_run", status=state,
        organization_id="private-org", created_by=actor, updated_by=actor, created_at=at, updated_at=at,
        payload={"execution_status":state,"completed_at":at.isoformat(),"snapshot_created_at":at.isoformat(),
                 "schedule_id":"private-schedule","scheduled_for":at.isoformat(),
                 "input_scope":{"scope_status":"validated","organization_id":scope,"transaction_count":count},
                 "progress":{"transactions_attempted":count,"pending_remaining":0}}))


def test_verified_reconciliation_expires_and_fails_closed_for_new_failure(db):
    _run(db, "completed", age=880)
    result=read_reconciliation_evidence(db[3], environment="production", now=NOW)
    assert set(result)=={"reconciliation","workflow-scheduler"}
    assert result["reconciliation"]["validUntil"]==(NOW+timedelta(seconds=20)).isoformat()
    assert "private-" not in repr(result)
    assert not read_reconciliation_evidence(db[3], environment="production", now=NOW+timedelta(seconds=21))
    _run(db,"failed",age=5)
    assert not read_reconciliation_evidence(db[3], environment="production", now=NOW)


@pytest.mark.parametrize("params",[{"actor":"manual-user"},{"age":901},{"count":0},{"age":-5},{"scope":"wrong-org"}])
def test_wrong_reconciliation_origin_or_age_is_unverified(db, params):
    _run(db,"completed",**params)
    assert not read_reconciliation_evidence(db[3], environment="production", now=NOW)
