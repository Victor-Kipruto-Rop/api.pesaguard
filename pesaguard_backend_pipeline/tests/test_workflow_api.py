import importlib
import os
import tempfile

import pytest
from auth_rbac import AuthRBAC
from auth_seed import seed_account
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import workflow_models  # noqa: F401
from workflow_api import create_workflow_blueprint


@pytest.fixture()
def workflow_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "workflow_test.db")
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
        monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
        import app_2
        app_2 = importlib.reload(app_2)
        app_2.Base.metadata.create_all(app_2.engine)
        from action_audit import Base as AuditBase
        from auth_rbac import _RevocationBase
        AuditBase.metadata.create_all(app_2.primary_engine)
        _RevocationBase.metadata.create_all(app_2.primary_engine)
        app_2.app.config.update(TESTING=True)
        app_2.app.register_blueprint(create_workflow_blueprint(app_2.SessionLocal))
        with app_2.SessionLocal() as session:
            session.add(app_2.UserAccount(
                id="workflow-admin", tenant_id="tenant-a", username="workflow-admin",
                roles=["admin"], permissions=[], status="active", authorization_version=1,
            ))
            session.add(app_2.UserAccount(
                id="workflow-admin-b", tenant_id="tenant-b", username="workflow-admin-b",
                roles=["admin"], permissions=[], status="active", authorization_version=1,
            ))
            session.commit()
        seed_account(app_2.SessionLocal, user_id="workflow-admin", tenant_id="tenant-a", roles=["admin"])
        token = AuthRBAC.generate_token(
            user_id="workflow-admin", username="workflow-admin", tenant_id="tenant-a", roles=["admin"]
        )
        with app_2.app.test_client() as client:
            yield client, app_2, {"Authorization": f"Bearer {token}"}


def test_workflow_records_are_persisted_and_tenant_scoped(workflow_client):
    client, app_module, headers = workflow_client
    created = client.post(
        "/api/v1/data-quality-findings",
        headers=headers,
        json={"title": "Missing ledger reference", "payload": {"severity": "high", "finding_code": "LEDGER_REF_MISSING"}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["tenant_id"] == "tenant-a"
    assert item["status"] == "open"
    assert item["payload"]["finding_code"] == "LEDGER_REF_MISSING"

    # Workflow mutations and their audit outbox event commit atomically.
    from action_audit import ActionAuditEntry, AuditOutboxEntry
    with app_module.SessionLocal() as session:
        audit = session.query(ActionAuditEntry).filter(
            ActionAuditEntry.tenant_id == "tenant-a",
            ActionAuditEntry.resource_id == item["id"],
            ActionAuditEntry.action == "configuration.created",
        ).one()
        outbox = session.query(AuditOutboxEntry).filter(
            AuditOutboxEntry.audit_id == audit.id,
            AuditOutboxEntry.tenant_id == "tenant-a",
        ).one()
        assert audit.details["domain"] == "data_quality_finding"
        assert audit.details["operation"] == "created"
        assert outbox.event_type == "workflow.created"

    listed = client.get("/api/v1/data-quality-findings?page=1&per_page=10", headers=headers)
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    assert listed.get_json()["items"][0]["id"] == item["id"]

    with app_module.SessionLocal() as session:
        from workflow_models import TenantWorkflowRecord
        session.add(TenantWorkflowRecord(
            id="wf-tenant-b", tenant_id="tenant-b", domain="data_quality_finding", status="open",
            title="Other tenant finding", payload={}, created_by="user-b", updated_by="user-b",
        ))
        session.commit()
    listed = client.get("/api/v1/data-quality-findings", headers=headers)
    assert listed.get_json()["total"] == 1
    assert all(row["tenant_id"] == "tenant-a" for row in listed.get_json()["items"])


def test_settlement_and_refund_apis_only_record_review_requests(workflow_client):
    client, _, headers = workflow_client
    rejected = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={"title": "Refund request", "payload": {"amount": 100, "currency": "KES", "execute_payment": True}},
    )
    assert rejected.status_code == 400

    created = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={"title": "Refund review request", "payload": {"amount": 100, "currency": "KES", "transaction_id": "txn_test"}},
    )
    assert created.status_code == 201
    assert created.get_json()["item"]["status"] == "requested"


def test_schedule_validation_and_report_summary_execution(workflow_client):
    client, _, headers = workflow_client
    invalid = client.post(
        "/api/v1/reconciliation-schedules",
        headers=headers,
        json={"title": "Nightly reconciliation", "payload": {"cadence": "whenever"}},
    )
    assert invalid.status_code == 400

    invalid_timezone = client.post(
        "/api/v1/reconciliation-schedules",
        headers=headers,
        json={"title": "Invalid timezone", "payload": {"cadence": "daily", "timezone": "Mars/Olympus", "enabled": True}},
    )
    assert invalid_timezone.status_code == 400

    invalid_report_schedule = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={"title": "Invalid report schedule", "payload": {"report_type": "transactions", "schedule": {"cadence": "whenever"}}},
    )
    assert invalid_report_schedule.status_code == 400

    scheduled = client.post(
        "/api/v1/reconciliation-schedules",
        headers=headers,
        json={"title": "Nightly reconciliation", "payload": {"cadence": "daily", "timezone": "Africa/Nairobi", "enabled": True}},
    )
    assert scheduled.status_code == 201
    assert scheduled.get_json()["item"]["status"] == "scheduled"

    report = client.post(
        "/api/v1/report-runs",
        headers=headers,
        json={"title": "Reconciliation summary", "payload": {"report_type": "reconciliation_summary"}},
    )
    assert report.status_code == 201
    item = report.get_json()["item"]
    assert item["status"] == "completed"
    assert item["payload"]["result"]["report_type"] == "reconciliation_summary"
    assert item["payload"]["execution_mode"] == "synchronous_summary"

    with app_module.SessionLocal() as session:
        from communications.fcm_outbox import FcmPushOutboxEntry
        push = session.query(FcmPushOutboxEntry).filter_by(
            tenant_id="tenant-a", user_id="workflow-admin",
            event_type="report_ready", event_id=item["id"],
        ).one()
        assert push.status == "pending"

    download = client.get(f"/api/v1/report-runs/{item['id']}/download", headers=headers)
    assert download.status_code == 200
    assert download.mimetype == "text/csv"
    assert "attachment;" in download.headers["Content-Disposition"]
    assert "transaction_count" in download.get_data(as_text=True)


def test_workflow_update_uses_version_conflict_guard(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={"title": "Review suspicious transaction", "payload": {"evidence": [{"type": "transaction", "reference": "txn_123"}]}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    updated = client.patch(
        f"/api/v1/fraud-investigations/{item['id']}",
        headers=headers,
        json={"version": 999, "status": "in_progress"},
    )
    assert updated.status_code == 409
    updated = client.patch(
        f"/api/v1/fraud-investigations/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "in_progress"},
    )
    assert updated.status_code == 200
    assert updated.get_json()["item"]["status"] == "in_progress"



def test_matching_rule_delete_is_auditable_soft_disable(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={"title": "M-Pesa exact reference", "payload": {"currency": "KES", "amount_tolerance": 0, "time_window_minutes": 5}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    deleted = client.delete("/api/v1/matching-rules/" + item["id"], headers=headers)
    assert deleted.status_code == 200
    assert deleted.get_json()["item"]["status"] == "disabled"
    assert deleted.get_json()["disabled"] is True



def test_investigation_evidence_is_append_only_and_rejects_sensitive_fields(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={"title": "Investigate suspicious duplicate", "payload": {"evidence": []}},
    )
    assert created.status_code == 201
    case_id = created.get_json()["item"]["id"]

    blocked = client.post(
        f"/api/v1/fraud-investigations/{case_id}/evidence",
        headers=headers,
        json={"evidence": {"type": "transaction_reference", "raw_payload": {"secret": "do-not-store"}}},
    )
    assert blocked.status_code == 400

    added = client.post(
        f"/api/v1/fraud-investigations/{case_id}/evidence",
        headers=headers,
        json={"evidence": {"type": "transaction_reference", "reference": "internal-ref-123", "note": "Compare with ledger"}},
    )
    assert added.status_code == 201
    evidence = added.get_json()["item"]["payload"]["evidence"]
    assert len(evidence) == 1
    assert evidence[0]["reference"] == "internal-ref-123"
    assert evidence[0]["added_by"] == "workflow-admin"



def test_workflow_creation_cannot_bypass_review_or_execution_transitions(workflow_client):
    client, _, headers = workflow_client
    attempts = [
        (
            "/api/v1/settlement-reviews",
            {"title": "Bypass settlement review", "status": "approved", "payload": {"amount": 100, "currency": "KES"}},
        ),
        (
            "/api/v1/refund-reversal-requests",
            {"title": "Bypass refund review", "status": "approved", "payload": {"amount": 100, "currency": "KES"}},
        ),
        (
            "/api/v1/privacy-requests",
            {"title": "Bypass privacy review", "status": "completed", "payload": {"request_type": "deletion"}},
        ),
        (
            "/api/v1/report-runs",
            {"title": "Fake completed report", "status": "completed", "payload": {"report_type": "transactions"}},
        ),
        (
            "/api/v1/matching-rules",
            {"title": "Unreviewed active rule", "status": "open", "payload": {"amount_tolerance": 0, "time_window_minutes": 5}},
        ),
    ]
    for endpoint, body in attempts:
        response = client.post(endpoint, headers=headers, json=body)
        assert response.status_code == 400
        assert response.get_json()["error"] == "invalid_initial_status"

    scheduled_without_config = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={"title": "Unconfigured schedule", "status": "scheduled", "payload": {"report_type": "transactions"}},
    )
    assert scheduled_without_config.status_code == 400
    assert scheduled_without_config.get_json()["error"] == "schedule_required"


def test_schedules_cannot_enter_scheduled_state_without_valid_config(workflow_client):
    client, _, headers = workflow_client
    definition = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={"title": "Unscheduled report", "payload": {"report_type": "transactions"}},
    )
    assert definition.status_code == 201
    definition_item = definition.get_json()["item"]
    scheduled_report = client.patch(
        f"/api/v1/report-definitions/{definition_item['id']}",
        headers=headers,
        json={"status": "scheduled", "version": definition_item["version"]},
    )
    assert scheduled_report.status_code == 400
    assert scheduled_report.get_json()["error"] == "schedule_required"

    schedule = client.post(
        "/api/v1/reconciliation-schedules",
        headers=headers,
        json={"title": "Disabled schedule", "payload": {"cadence": "daily", "enabled": False}},
    )
    assert schedule.status_code == 201
    schedule_item = schedule.get_json()["item"]
    scheduled_reconciliation = client.patch(
        f"/api/v1/reconciliation-schedules/{schedule_item['id']}",
        headers=headers,
        json={"status": "scheduled", "version": schedule_item["version"]},
    )
    assert scheduled_reconciliation.status_code == 400
    assert scheduled_reconciliation.get_json()["error"] == "schedule_required"


def test_support_case_conversation_is_append_only_versioned_and_tenant_scoped(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/support-cases",
        headers=headers,
        json={"title": "M-Pesa callback delay", "payload": {"category": "integration"}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    case_id = item["id"]

    added = client.post(
        f"/api/v1/support-cases/{case_id}/messages",
        headers=headers,
        json={"message": "Our M-Pesa callback appears delayed.", "version": item["version"]},
    )
    assert added.status_code == 201
    assert added.get_json()["item"]["author_type"] == "customer"
    assert added.get_json()["version"] == item["version"] + 1

    history = client.get(f"/api/v1/support-cases/{case_id}/messages", headers=headers)
    assert history.status_code == 200
    assert history.get_json()["total"] == 1
    assert history.get_json()["items"][0]["message"] == "Our M-Pesa callback appears delayed."

    stale = client.post(
        f"/api/v1/support-cases/{case_id}/messages",
        headers=headers,
        json={"message": "This should not overwrite history.", "version": item["version"]},
    )
    assert stale.status_code == 409

    injected = client.patch(
        f"/api/v1/support-cases/{case_id}",
        headers=headers,
        json={"payload": {"messages": [{"message": "overwrite"}]}, "version": added.get_json()["version"]},
    )
    assert injected.status_code == 400

    metadata_update = client.patch(
        f"/api/v1/support-cases/{case_id}",
        headers=headers,
        json={"payload": {"category": "integration", "priority": "high"}, "version": added.get_json()["version"]},
    )
    assert metadata_update.status_code == 200
    preserved = client.get(f"/api/v1/support-cases/{case_id}/messages", headers=headers)
    assert preserved.get_json()["total"] == 1
    assert preserved.get_json()["items"][0]["id"] == added.get_json()["item"]["id"]


def test_notification_preferences_are_user_and_tenant_scoped(workflow_client):
    client, app_module, headers = workflow_client
    initial = client.get("/api/v1/notifications/preferences", headers=headers)
    assert initial.status_code == 200
    assert initial.get_json()["item"]["channels"] == ["push"]

    saved = client.patch(
        "/api/v1/notifications/preferences",
        headers=headers,
        json={
            "channels": ["push", "email"],
            "quiet_hours_start": "21:00",
            "quiet_hours_end": "07:00",
            "timezone": "Africa/Nairobi",
        },
    )
    assert saved.status_code == 200
    assert saved.get_json()["item"]["channels"] == ["email", "push"]
    assert saved.get_json()["item"]["quiet_hours_start"] == "21:00"

    invalid = client.patch(
        "/api/v1/notifications/preferences",
        headers=headers,
        json={"channels": ["sms"], "quiet_hours_start": "25:00", "quiet_hours_end": "07:00"},
    )
    assert invalid.status_code == 400

    with app_module.SessionLocal() as session:
        from communications.models import CommunicationPreference
        rows = session.query(CommunicationPreference).all()
        assert len(rows) == 1
        assert rows[0].tenant_id == "tenant-a"
        assert rows[0].recipient == "workflow-admin"


def test_notification_preferences_are_user_scoped_and_validated(workflow_client):
    client, app_module, headers = workflow_client
    default = client.get("/api/v1/notifications/preferences", headers=headers)
    assert default.status_code == 200
    assert default.get_json()["item"]["channels"] == ["push"]

    invalid = client.patch(
        "/api/v1/notifications/preferences", headers=headers,
        json={"channels": ["push", "sms"]},
    )
    assert invalid.status_code == 400
    invalid_hours = client.patch(
        "/api/v1/notifications/preferences", headers=headers,
        json={"quiet_hours_start": "22:00"},
    )
    assert invalid_hours.status_code == 400

    saved = client.patch(
        "/api/v1/notifications/preferences", headers=headers,
        json={"channels": ["push"], "quiet_hours_start": "21:00",
              "quiet_hours_end": "07:00", "timezone": "Africa/Nairobi"},
    )
    assert saved.status_code == 200
    assert saved.get_json()["item"]["quiet_hours_start"] == "21:00"
    assert saved.get_json()["item"]["timezone"] == "Africa/Nairobi"

    with app_module.SessionLocal() as session:
        from communications.models import CommunicationPreference
        row = session.query(CommunicationPreference).filter_by(
            tenant_id="tenant-a", recipient="workflow-admin"
        ).one()
        assert row.marketing_opt_in == 0


def test_support_case_messages_are_versioned_append_only(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/support-cases", headers=headers,
        json={"title": "Callback delay", "payload": {"category": "integration"}},
    )
    assert created.status_code == 201
    case = created.get_json()["item"]

    sent = client.post(
        f"/api/v1/support-cases/{case['id']}/messages", headers=headers,
        json={"message": "We are seeing delayed callback processing.", "version": case["version"]},
    )
    assert sent.status_code == 201
    assert sent.get_json()["item"]["author_type"] == "customer"

    stale = client.post(
        f"/api/v1/support-cases/{case['id']}/messages", headers=headers,
        json={"message": "This should conflict.", "version": case["version"]},
    )
    assert stale.status_code == 409

    read = client.get(f"/api/v1/support-cases/{case['id']}/messages", headers=headers)
    assert read.status_code == 200
    assert read.get_json()["total"] == 1

    forbidden = client.post(
        f"/api/v1/support-cases/{case['id']}/messages", headers=headers,
        json={"message": "Authorization: Bearer secret-token", "version": sent.get_json()["version"]},
    )
    assert forbidden.status_code == 400
