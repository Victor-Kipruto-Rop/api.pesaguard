import importlib
import io
import os
import tempfile
import uuid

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


def test_support_request_submission_queues_notification_and_admin_queue_is_restricted(workflow_client, monkeypatch):
    client, app_module, headers = workflow_client
    import workflow_api

    invalid = client.post(
        "/api/v1/support-cases",
        headers=headers,
        json={
            "title": "Workspace access",
            "description": "We cannot sign in to the workspace.",
            "payload": {"category": "account_access", "request_type": "unknown"},
        },
    )
    assert invalid.status_code == 400

    created = client.post(
        "/api/v1/support-cases",
        headers=headers,
        json={
            "title": "Workspace access",
            "description": "We cannot sign in to the workspace.",
            "payload": {"category": "account_access", "request_type": "issue"},
        },
    )
    assert created.status_code == 201
    draft = created.get_json()["item"]
    assert draft["status"] == "draft"
    assert draft["payload"]["attachments"] == []

    monkeypatch.setenv("PESAGUARD_SUPPORT_RECIPIENT", "support@example.com")
    queued = []

    class StubEmailService:
        def __init__(self, _session, provider=None):
            pass

        def enqueue(self, notification):
            queued.append(notification)

    monkeypatch.setattr(workflow_api, "EmailService", StubEmailService)
    monkeypatch.setattr(workflow_api, "build_default_provider_for_channel", lambda _channel: object())

    submitted = client.post(
        f"/api/v1/support-cases/{draft['id']}/submit",
        headers=headers,
    )
    assert submitted.status_code == 201
    submitted_item = submitted.get_json()["item"]
    assert submitted_item["status"] == "open"
    assert submitted_item["payload"]["request_reference"].startswith("PG-SUP-")
    assert len(queued) == 1
    assert queued[0].recipient == "support@example.com"
    assert queued[0].idempotency_key == f"support-case-submission:{draft['id']}"

    replay = client.post(f"/api/v1/support-cases/{draft['id']}/submit", headers=headers)
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    assert len(queued) == 1

    denied = client.get("/api/v1/admin/support-cases", headers=headers)
    assert denied.status_code == 403

    from auth_seed import seed_account

    seed_account(
        app_module.SessionLocal,
        user_id="support-platform-admin",
        tenant_id="platform",
        roles=["platform-admin"],
    )
    admin_token = AuthRBAC.generate_token(
        user_id="support-platform-admin",
        username="support-platform-admin",
        tenant_id="platform",
        roles=["platform-admin"],
    )
    admin_queue = client.get(
        "/api/v1/admin/support-cases",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert admin_queue.status_code == 200
    assert admin_queue.get_json()["total"] == 1
    assert admin_queue.get_json()["items"][0]["id"] == draft["id"]


def test_support_request_attachments_use_tenant_scoped_storage(workflow_client, monkeypatch):
    client, _, headers = workflow_client
    import workflow_api

    created = client.post(
        "/api/v1/support-cases",
        headers=headers,
        json={
            "title": "Upload supporting document",
            "description": "Please review the attached report for this workspace.",
            "payload": {"category": "data_import", "request_type": "question"},
        },
    )
    assert created.status_code == 201
    record_id = created.get_json()["item"]["id"]
    stored = {}

    class StubR2Storage:
        def put_stream(self, key, stream, _content_type):
            stored[key] = stream.read()

        def open_stream(self, key):
            return io.BytesIO(stored[key])

        def delete(self, key):
            stored.pop(key, None)

    monkeypatch.setattr(workflow_api, "R2ObjectStore", StubR2Storage)
    invalid = client.post(
        f"/api/v1/support-cases/{record_id}/attachments",
        headers=headers,
        data={
            "upload_id": str(uuid.uuid4()),
            "file": (io.BytesIO(b"not a pdf"), "report.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
    )
    assert invalid.status_code == 400

    upload_id = str(uuid.uuid4())
    uploaded = client.post(
        f"/api/v1/support-cases/{record_id}/attachments",
        headers=headers,
        data={
            "upload_id": upload_id,
            "file": (io.BytesIO(b"%PDF-1.7\nsafe report"), "report.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 201
    attachment = uploaded.get_json()["attachment"]
    download = client.get(
        f"/api/v1/support-cases/{record_id}/attachments/{attachment['id']}",
        headers=headers,
    )
    assert download.status_code == 200
    assert download.data.startswith(b"%PDF-1.7")
    assert download.headers["Cache-Control"] == "private, no-store"

    other_tenant_token = AuthRBAC.generate_token(
        user_id="workflow-admin-b",
        username="workflow-admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    cross_tenant = client.get(
        f"/api/v1/support-cases/{record_id}/attachments/{attachment['id']}",
        headers={"Authorization": f"Bearer {other_tenant_token}"},
    )
    assert cross_tenant.status_code == 404


def test_settlement_and_refund_apis_only_record_review_requests(workflow_client):
    client, app_module, headers = workflow_client
    from models import Organization, OrganizationMembership

    # The optional refund/reversal review workflow is available only to an
    # approved workspace. Seed an invited admin instead of relaxing that gate.
    seed_account(app_module.SessionLocal, user_id="workflow-owner", tenant_id="tenant-a", roles=["org-admin"])
    with app_module.SessionLocal() as session:
        session.add(Organization(
            id="workflow-active-org", tenant_id="tenant-a", name="Synthetic workspace",
            slug="workflow-active-org", owner_user_id="workflow-owner", status="active",
        ))
        session.flush()
        session.add(OrganizationMembership(
            id="workflow-active-admin", tenant_id="tenant-a", organization_id="workflow-active-org",
            user_id="workflow-admin", role="admin", active=True,
        ))
        session.commit()
    rejected = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={"title": "Refund request", "payload": {"amount": 100, "currency": "KES", "execute_payment": True}},
    )
    assert rejected.status_code == 400, rejected.get_json()
    assert rejected.get_json()["error"] == "validation_error"

    created = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={"title": "Refund review request", "payload": {"amount": 100, "currency": "KES", "transaction_id": "txn_test"}},
    )
    assert created.status_code == 201, created.get_json()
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


def test_report_email_digest_requires_explicit_opt_in_and_supported_summary(workflow_client):
    client, _, headers = workflow_client
    invalid_value = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={
            "title": "Invalid digest preference",
            "status": "scheduled",
            "payload": {
                "report_type": "reconciliation_summary",
                "schedule": {"cadence": "daily", "email_digest": "yes"},
            },
        },
    )
    assert invalid_value.status_code == 400

    invalid_report = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={
            "title": "Unsupported digest report",
            "status": "scheduled",
            "payload": {
                "report_type": "transactions",
                "schedule": {"cadence": "daily", "email_digest": True},
            },
        },
    )
    assert invalid_report.status_code == 400

    opted_in = client.post(
        "/api/v1/report-definitions",
        headers=headers,
        json={
            "title": "Reconciliation email summary",
            "status": "scheduled",
            "payload": {
                "report_type": "reconciliation_summary",
                "schedule": {
                    "cadence": "daily",
                    "timezone": "Africa/Nairobi",
                    "enabled": True,
                    "email_digest": True,
                },
            },
        },
    )
    assert opted_in.status_code == 201
    assert opted_in.get_json()["item"]["payload"]["schedule"]["email_digest"] is True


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
