import importlib
import io
import os
import tempfile
import uuid
from datetime import UTC, datetime
from decimal import Decimal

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
        seed_account(app_2.SessionLocal, user_id="workflow-admin-b", tenant_id="tenant-b", roles=["admin"])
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
    details = client.get(f"/api/v1/data-quality-findings/{item['id']}", headers=headers)
    assert details.status_code == 200
    assert details.get_json()["item"]["id"] == item["id"]
    assert details.get_json()["item"]["domain"] == "data_quality_finding"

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
    assert client.get("/api/v1/data-quality-findings/wf-tenant-b", headers=headers).status_code == 404


def test_fraud_investigation_creation_notifies_only_verified_authorized_tenant_users(workflow_client):
    client, app_module, headers = workflow_client
    with app_module.SessionLocal() as session:
        session.add_all([
            app_module.UserAccount(
                id="risk-investigator-a",
                tenant_id="tenant-a",
                username="Risk investigator",
                email="risk@example.com",
                roles=["risk-investigator"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            app_module.UserAccount(
                id="risk-investigator-a2",
                tenant_id="tenant-a",
                username="Second risk investigator",
                email="risk-two@example.com",
                roles=["risk_investigator"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            app_module.UserAccount(
                id="unverified-investigator-a",
                tenant_id="tenant-a",
                username="Unverified investigator",
                email="unverified@example.com",
                roles=["risk-investigator"],
                permissions=[],
                attributes={"email_verified": False},
                status="active",
            ),
            app_module.UserAccount(
                id="ordinary-user-a",
                tenant_id="tenant-a",
                username="Ordinary user",
                email="ordinary@example.com",
                roles=["viewer"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            app_module.UserAccount(
                id="risk-investigator-other-tenant",
                tenant_id="tenant-b",
                username="Other tenant investigator",
                email="other@example.com",
                roles=["risk-investigator"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
        ])
        session.commit()

    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={
            "title": "Potential account takeover",
            "description": "Privileged investigation notes stay out of email.",
            "payload": {"evidence": []},
        },
    )
    assert created.status_code == 201
    case = created.get_json()["item"]

    triaged = client.patch(
        f"/api/v1/fraud-investigations/{case['id']}",
        headers=headers,
        json={"status": "triage", "version": case["version"]},
    )
    assert triaged.status_code == 200
    content_update = client.patch(
        f"/api/v1/fraud-investigations/{case['id']}",
        headers=headers,
        json={
            "description": "A later note remains in the authenticated case record.",
            "version": triaged.get_json()["item"]["version"],
        },
    )
    assert content_update.status_code == 200
    cross_tenant_assignment = client.post(
        f"/api/v1/fraud-investigations/{case['id']}/assignment",
        headers=headers,
        json={
            "investigator_user_id": "risk-investigator-other-tenant",
            "version": content_update.get_json()["item"]["version"],
        },
    )
    assert cross_tenant_assignment.status_code == 404
    unverified_assignment = client.post(
        f"/api/v1/fraud-investigations/{case['id']}/assignment",
        headers=headers,
        json={
            "investigator_user_id": "unverified-investigator-a",
            "version": content_update.get_json()["item"]["version"],
        },
    )
    assert unverified_assignment.status_code == 404
    assigned = client.post(
        f"/api/v1/fraud-investigations/{case['id']}/assignment",
        headers=headers,
        json={
            "investigator_user_id": "risk-investigator-a",
            "version": content_update.get_json()["item"]["version"],
        },
    )
    assert assigned.status_code == 200
    assignment_payload_edit = client.patch(
        f"/api/v1/fraud-investigations/{case['id']}",
        headers=headers,
        json={
            "payload": {
                "evidence": [],
                "assigned_investigator_user_id": "ordinary-user-a",
            },
            "version": assigned.get_json()["item"]["version"],
        },
    )
    assert assignment_payload_edit.status_code == 400
    replay_assignment = client.post(
        f"/api/v1/fraud-investigations/{case['id']}/assignment",
        headers=headers,
        json={
            "investigator_user_id": "risk-investigator-a",
            "version": assigned.get_json()["item"]["version"],
        },
    )
    assert replay_assignment.status_code == 200
    assert replay_assignment.get_json()["already_assigned"] is True
    reassigned = client.post(
        f"/api/v1/fraud-investigations/{case['id']}/assignment",
        headers=headers,
        json={
            "investigator_user_id": "risk-investigator-a2",
            "version": assigned.get_json()["item"]["version"],
        },
    )
    assert reassigned.status_code == 200
    resolved = client.patch(
        f"/api/v1/fraud-investigations/{case['id']}",
        headers=headers,
        json={"status": "resolved", "version": reassigned.get_json()["item"]["version"]},
    )
    assert resolved.status_code == 200

    from communications.models import CommunicationNotification, CommunicationOutboxEntry

    with app_module.SessionLocal() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a",
        ).all()
        catalog_notifications = [
            notification for notification in notifications
            if notification.template_id in {
                "email.catalog.investigation_case_created",
                "email.catalog.investigation_case_assigned",
                "email.catalog.investigation_case_reassigned",
                "email.catalog.investigation_case_updated",
                "email.catalog.investigation_case_resolved",
            }
        ]
        assert {notification.template_id for notification in catalog_notifications} == {
            "email.catalog.investigation_case_created",
            "email.catalog.investigation_case_assigned",
            "email.catalog.investigation_case_reassigned",
            "email.catalog.investigation_case_updated",
            "email.catalog.investigation_case_resolved",
        }
        assert len(catalog_notifications) == 9
        assert {
            notification.recipient
            for notification in catalog_notifications
        } == {"risk@example.com", "risk-two@example.com"}
        assigned_notifications = [
            notification for notification in catalog_notifications
            if notification.template_id == "email.catalog.investigation_case_assigned"
        ]
        assert [notification.recipient for notification in assigned_notifications] == ["risk@example.com"]
        for notification in catalog_notifications:
            assert case["id"] in notification.idempotency_key
            assert "Privileged investigation notes" not in notification.metadata_json["text"]
            assert "Potential account takeover" not in notification.metadata_json["text"]
            outbox = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
            ).one()
            assert outbox.status == "pending"


def test_column_mapping_drafts_are_validated_audited_and_tenant_scoped(workflow_client):
    client, app_module, headers = workflow_client
    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    seed_account(
        app_module.SessionLocal,
        user_id="workflow-admin",
        tenant_id="tenant-a",
        roles=["admin"],
    )
    headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin",
            username="workflow-admin",
            tenant_id="tenant-a",
            roles=["admin"],
        ),
    }
    body = {
        "title": "M-Pesa statement v1",
        "description": "Unactivated mapping draft",
        "payload": {
            "source": "mpesa_csv",
            "fields": {
                "provider_transaction_id": "Receipt No",
                "amount": "Paid In",
                "currency": "Currency",
                "transaction_time": "Completion Time",
            },
            "timestamp_format": "dd/MM/yyyy",
            "decimal_separator": ".",
            "thousands_separator": ",",
        },
    }

    created = client.post("/api/v1/column-mappings", headers=headers, json=body)
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["tenant_id"] == "tenant-a"
    assert item["domain"] == "column_mapping"
    assert item["status"] == "draft"
    assert item["version"] == 1
    assert item["payload"] == body["payload"]

    with app_module.SessionLocal() as session:
        from action_audit import ActionAuditEntry

        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id=item["id"],
            action="configuration.created",
        ).one()
        assert audit.details["domain"] == "column_mapping"
        assert audit.details["operation"] == "created"

    listed = client.get("/api/v1/column-mappings?page=1&per_page=10", headers=headers)
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    assert listed.get_json()["items"][0]["id"] == item["id"]
    assert client.get(f"/api/v1/column-mappings/{item['id']}", headers=headers).status_code == 200

    activation = client.patch(
        f"/api/v1/column-mappings/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "active"},
    )
    assert activation.status_code == 400
    assert activation.get_json()["error"] == "validation_error"

    updated = client.patch(
        f"/api/v1/column-mappings/{item['id']}",
        headers=headers,
        json={"version": item["version"], "title": "M-Pesa statement revised"},
    )
    assert updated.status_code == 200
    assert updated.get_json()["item"]["version"] == item["version"] + 1
    assert updated.get_json()["item"]["title"] == "M-Pesa statement revised"

    stale_update = client.patch(
        f"/api/v1/column-mappings/{item['id']}",
        headers=headers,
        json={"version": item["version"], "title": "Outdated mapping edit"},
    )
    assert stale_update.status_code == 409
    assert stale_update.get_json()["error"] == "version_conflict"

    invalid_mapping = client.post(
        "/api/v1/column-mappings",
        headers=headers,
        json={
            **body,
            "payload": {
                **body["payload"],
                "fields": {
                    "provider_transaction_id": "Amount",
                    "amount": "Amount",
                    "currency": "Currency",
                    "transaction_time": "Completion Time",
                },
            },
        },
    )
    assert invalid_mapping.status_code == 400

    seed_account(
        app_module.SessionLocal,
        user_id="workflow-admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-b",
            username="workflow-admin-b",
            tenant_id="tenant-b",
            roles=["admin"],
        ),
    }
    other_list = client.get("/api/v1/column-mappings", headers=other_tenant_headers)
    other_detail = client.get(
        f"/api/v1/column-mappings/{item['id']}",
        headers=other_tenant_headers,
    )
    assert other_list.status_code == 200
    assert other_list.get_json()["total"] == 0
    assert other_detail.status_code == 404


def test_column_mapping_preview_normalizes_sample_rows_without_persisting(workflow_client):
    client, app_module, headers = workflow_client
    from workflow_models import TenantWorkflowRecord

    mapping = {
        "source": "bank_csv",
        "fields": {
            "provider_transaction_id": "Receipt",
            "amount": "Paid",
            "currency": "Currency",
            "transaction_time": "Date",
        },
        "timestamp_format": "dd/MM/yyyy",
        "decimal_separator": ".",
        "thousands_separator": ",",
    }
    with app_module.SessionLocal() as session:
        before = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="column_mapping",
        ).count()

    response = client.post(
        "/api/v1/column-mappings/preview",
        headers=headers,
        json={
            "mapping": mapping,
            "rows": [
                {"Receipt": "TX-001", "Paid": "1,234.50", "Currency": "KES", "Date": "02/01/2026"},
                {"Receipt": "TX-002", "Paid": "12,34.00", "Currency": "kes", "Date": "31/02/2026"},
            ],
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["preview_only"] is True
    assert payload["valid_count"] == 1
    assert payload["invalid_count"] == 1
    assert payload["rows"][0] == {
        "row_number": 1,
        "valid": True,
        "canonical": {
            "provider_transaction_id": "TX-001",
            "amount": "1234.50",
            "currency": "KES",
            "transaction_time": "2026-01-02T00:00:00Z",
        },
        "errors": [],
    }
    assert payload["rows"][1]["errors"] == [
        "invalid_amount",
        "invalid_currency",
        "invalid_transaction_time",
    ]

    too_many_rows = client.post(
        "/api/v1/column-mappings/preview",
        headers=headers,
        json={"mapping": mapping, "rows": [{}] * 11},
    )
    assert too_many_rows.status_code == 400
    oversized = client.post(
        "/api/v1/column-mappings/preview",
        headers=headers,
        data=b" " * (20 * 1024 + 1),
        content_type="application/json",
    )
    assert oversized.status_code == 413
    with app_module.SessionLocal() as session:
        after = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="column_mapping",
        ).count()
    assert after == before


def test_validation_rule_drafts_are_versioned_tenant_scoped_and_inactive(workflow_client):
    client, app_module, headers = workflow_client
    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    seed_account(
        app_module.SessionLocal,
        user_id="validation-rule-admin",
        tenant_id="tenant-a",
        roles=["admin"],
    )
    headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="validation-rule-admin",
            username="validation-rule-admin",
            tenant_id="tenant-a",
            roles=["admin"],
        ),
    }
    body = {
        "title": "Positive amount check",
        "description": "Review positive amounts from M-Pesa imports.",
        "payload": {
            "source": "mpesa",
            "field": "amount",
            "condition": "positive_decimal",
            "severity": "blocking",
        },
    }

    created = client.post("/api/v1/validation-rules", headers=headers, json=body)
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["tenant_id"] == "tenant-a"
    assert item["domain"] == "validation_rule"
    assert item["status"] == "draft"
    assert item["version"] == 1
    assert item["payload"] == body["payload"]

    with app_module.SessionLocal() as session:
        from action_audit import ActionAuditEntry

        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id=item["id"],
            action="configuration.created",
        ).one()
        assert audit.details["domain"] == "validation_rule"

    listed = client.get("/api/v1/validation-rules", headers=headers)
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    assert client.get(f"/api/v1/validation-rules/{item['id']}", headers=headers).status_code == 200

    activation = client.patch(
        f"/api/v1/validation-rules/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "active"},
    )
    assert activation.status_code == 400

    invalid_condition = client.post(
        "/api/v1/validation-rules",
        headers=headers,
        json={
            **body,
            "payload": {
                "source": "mpesa",
                "field": "currency",
                "condition": "positive_decimal",
                "severity": "blocking",
            },
        },
    )
    assert invalid_condition.status_code == 400
    malformed_field = client.post(
        "/api/v1/validation-rules",
        headers=headers,
        json={
            **body,
            "payload": {
                "source": "mpesa",
                "field": {},
                "condition": "required",
                "severity": "warning",
            },
        },
    )
    assert malformed_field.status_code == 400

    seed_account(
        app_module.SessionLocal,
        user_id="validation-rule-admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="validation-rule-admin-b",
            username="validation-rule-admin-b",
            tenant_id="tenant-b",
            roles=["admin"],
        ),
    }
    other_list = client.get("/api/v1/validation-rules", headers=other_tenant_headers)
    other_detail = client.get(
        f"/api/v1/validation-rules/{item['id']}",
        headers=other_tenant_headers,
    )
    assert other_list.status_code == 200
    assert other_list.get_json()["total"] == 0
    assert other_detail.status_code == 404


def test_validation_rule_preview_is_bounded_and_does_not_persist_sample_values(workflow_client):
    client, app_module, headers = workflow_client
    rule = {
        "source": "mpesa",
        "field": "amount",
        "condition": "positive_decimal",
        "severity": "blocking",
    }

    response = client.post(
        "/api/v1/validation-rules/preview",
        headers=headers,
        json={"rule": rule, "sample_values": ["125.50", "0", "NaN", "not-a-number", ""]},
    )

    assert response.status_code == 200
    result = response.get_json()
    assert result["preview_only"] is True
    assert result["valid_count"] == 1
    assert result["invalid_count"] == 4
    assert result["rows"] == [
        {"row_number": 1, "valid": True, "severity": "blocking", "issue_code": None},
        {"row_number": 2, "valid": False, "severity": "blocking", "issue_code": "rule_condition_failed"},
        {"row_number": 3, "valid": False, "severity": "blocking", "issue_code": "rule_condition_failed"},
        {"row_number": 4, "valid": False, "severity": "blocking", "issue_code": "rule_condition_failed"},
        {"row_number": 5, "valid": False, "severity": "blocking", "issue_code": "rule_condition_failed"},
    ]
    assert "125.50" not in response.get_data(as_text=True)
    with app_module.SessionLocal() as session:
        from workflow_models import TenantWorkflowRecord

        assert session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="validation_rule",
        ).count() == 0

    invalid_rule = client.post(
        "/api/v1/validation-rules/preview",
        headers=headers,
        json={
            "rule": {**rule, "condition": "arbitrary_expression"},
            "sample_values": ["any"],
        },
    )
    assert invalid_rule.status_code == 400
    oversized_samples = client.post(
        "/api/v1/validation-rules/preview",
        headers=headers,
        json={"rule": rule, "sample_values": ["sample"] * 11},
    )
    assert oversized_samples.status_code == 400
    oversized_body = client.post(
        "/api/v1/validation-rules/preview",
        headers=headers,
        data=b"x" * (20 * 1024 + 1),
        content_type="application/json",
    )
    assert oversized_body.status_code == 413


@pytest.mark.parametrize(
    ("field", "condition", "sample_values", "valid_count"),
    [
        ("provider_transaction_id", "required", ["", "receipt-1"], 1),
        ("currency", "iso_currency_code", ["KES", "kes", "KE"], 1),
        (
            "transaction_time",
            "iso8601_timestamp",
            ["2026-01-02T03:04:05Z", "2026-01-02T03:04:05"],
            1,
        ),
    ],
)
def test_validation_rule_preview_evaluates_only_allowlisted_conditions(
    workflow_client,
    field,
    condition,
    sample_values,
    valid_count,
):
    client, _, headers = workflow_client
    response = client.post(
        "/api/v1/validation-rules/preview",
        headers=headers,
        json={
            "rule": {
                "source": "mpesa",
                "field": field,
                "condition": condition,
                "severity": "review",
            },
            "sample_values": sample_values,
        },
    )

    assert response.status_code == 200
    assert response.get_json()["valid_count"] == valid_count
    assert response.get_json()["invalid_count"] == len(sample_values) - valid_count


def test_data_quality_trends_are_windowed_and_tenant_scoped(workflow_client):
    from datetime import datetime, timedelta, timezone
    from workflow_models import TenantWorkflowRecord

    client, app_module, headers = workflow_client
    created = client.post(
        "/api/v1/data-quality-findings",
        headers=headers,
        json={"title": "Missing ledger reference", "payload": {"severity": "high"}},
    )
    assert created.status_code == 201
    finding_id = created.get_json()["item"]["id"]
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    with app_module.SessionLocal() as session:
        finding = session.query(TenantWorkflowRecord).filter_by(
            id=finding_id,
            tenant_id="tenant-a",
        ).one()
        finding.created_at = yesterday
        finding.status = "resolved"
        session.add(TenantWorkflowRecord(
            id="wf-tenant-b-trend",
            tenant_id="tenant-b",
            domain="data_quality_finding",
            status="open",
            title="Other tenant finding",
            payload={},
            created_by="user-b",
            updated_by="user-b",
            created_at=yesterday,
        ))
        session.commit()

    response = client.get(
        "/api/v1/analytics/data-quality-trends?days=7",
        headers=headers,
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["window_days"] == 7
    assert payload["total_findings"] == 1
    assert payload["status_counts"] == {
        "open": 0,
        "triage": 0,
        "in_progress": 0,
        "resolved": 1,
        "closed": 0,
    }
    assert len(payload["series"]) == 7
    assert sum(day["new_findings"] for day in payload["series"]) == 1
    assert next(day for day in payload["series"] if day["new_findings"] == 1)["date"] == yesterday.date().isoformat()

    invalid_window = client.get(
        "/api/v1/analytics/data-quality-trends?days=8",
        headers=headers,
    )
    assert invalid_window.status_code == 400
    assert invalid_window.get_json()["error"] == "invalid_window"


def test_reconciliation_run_pages_are_tenant_scoped_and_versioned(workflow_client):
    client, app_module, headers = workflow_client
    from models import ExpectedLedgerEntry
    with app_module.SessionLocal() as session:
        for tenant_id, user_id in (
            ("tenant-a", "workflow-admin"),
            ("tenant-b", "workflow-admin-b"),
        ):
            organization_id = f"{tenant_id}-organization"
            account = session.query(app_module.UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).one()
            account.attributes = {
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            }
            session.add(app_module.Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=f"{tenant_id} Organization",
                slug=f"{tenant_id}-organization",
                owner_user_id=user_id,
                status="active",
                settings={"activation": {"status": "ACTIVE"}},
            ))
            session.add(app_module.OrganizationMembership(
                id=f"{organization_id}-{user_id}-membership",
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=user_id,
                role="owner",
                active=True,
            ))
        reconciliation_period = datetime(2026, 10, 18, 0, 3, tzinfo=UTC)
        session.add_all([
            app_module.ImportJob(
                id="ledger-import-a",
                tenant_id="tenant-a",
                source="expected_ledger",
                filename="tenant-a-ledger.csv",
                file_format="csv",
                object_key="tenant-a/imports/tenant-a-ledger.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
            ),
            ExpectedLedgerEntry(
                id="ledger-entry-a",
                tenant_id="tenant-a",
                import_id="ledger-import-a",
                row_number=1,
                expected_reference="LEDGER-A",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000001",
                expected_at=reconciliation_period,
            ),
            app_module.Transaction(
                id="reconciliation-txn-a",
                trans_id="MPESA-RUN-A",
                tenant_id="tenant-a",
                provider_account_id="600001",
                provider="mpesa",
                trans_amount=Decimal("125.00"),
                currency="KES",
                msisdn="254700000001",
                business_short_code="600001",
                trans_time="20261018003000",
                raw_payload={"TransID": "MPESA-RUN-A"},
                status="RECEIVED",
                lifecycle_stage="STORED",
                created_at=reconciliation_period,
            ),
            app_module.ProcessedTransaction(
                id="reconciliation-processed-a",
                daraja_trans_id="MPESA-RUN-A",
                tenant_id="tenant-a",
                provider_account_id="600001",
                status="received",
                reconciliation_status="pending",
                received_at=reconciliation_period,
            ),
        ])
        session.commit()

    created = client.post(
        "/api/v1/reconciliation-runs",
        headers={**headers, "Idempotency-Key": "reconciliation-run-test-1"},
        json={
            "title": "Nightly tenant reconciliation",
            "payload": {
                "start_at": "2026-10-18T00:00:00+00:00",
                "end_at": "2026-10-18T00:05:00+00:00",
                "provider_account_id": "600001",
                "expected_ledger_import_id": "ledger-import-a",
                "max_transactions": 25,
                "execution_status": "completed",
                "progress": {"transactions_attempted": 25, "match_status_counts": {"MATCHED": 25}},
                "started_at": "2026-10-18T00:00:00+00:00",
                "completed_at": "2026-10-18T00:01:00+00:00",
                "lease_expires_at": "2026-10-18T00:05:00+00:00",
                "failure_reason": "spoofed",
            },
        },
    )
    assert created.status_code == 201, created.get_json()
    item = created.get_json()["item"]
    assert item["status"] == "requested"
    assert item["payload"]["execution_status"] == "queued_for_reconciliation_worker"
    assert not {
        "progress",
        "started_at",
        "completed_at",
        "lease_expires_at",
        "failure_reason",
    }.intersection(item["payload"])
    replay = client.post(
        "/api/v1/reconciliation-runs",
        headers={**headers, "Idempotency-Key": "reconciliation-run-test-1"},
        json={
            "title": "Nightly tenant reconciliation",
            "payload": {
                "start_at": "2026-10-18T00:00:00+00:00",
                "end_at": "2026-10-18T00:05:00+00:00",
                "provider_account_id": "600001",
                "expected_ledger_import_id": "ledger-import-a",
                "max_transactions": 25,
                "execution_status": "completed",
                "progress": {"transactions_attempted": 25, "match_status_counts": {"MATCHED": 25}},
                "started_at": "2026-10-18T00:00:00+00:00",
                "completed_at": "2026-10-18T00:01:00+00:00",
                "lease_expires_at": "2026-10-18T00:05:00+00:00",
                "failure_reason": "spoofed",
            },
        },
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    assert replay.get_json()["item"]["id"] == item["id"]

    conflict = client.post(
        "/api/v1/reconciliation-runs",
        headers={**headers, "Idempotency-Key": "reconciliation-run-test-1"},
        json={"title": "Different reconciliation", "payload": {"max_transactions": 25}},
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"] == "idempotency_conflict"

    listed = client.get(
        "/api/v1/reconciliation-runs?page=1&per_page=10&status=requested&q=Nightly",
        headers=headers,
    )
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    assert listed.get_json()["items"][0]["id"] == item["id"]

    detail = client.get(f"/api/v1/reconciliation-runs/{item['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.get_json()["item"]["payload"]["execution_status"] == "queued_for_reconciliation_worker"

    queued = client.patch(
        f"/api/v1/reconciliation-runs/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "queued"},
    )
    assert queued.status_code == 200
    assert queued.get_json()["item"]["version"] == item["version"] + 1
    assert queued.get_json()["item"]["payload"]["execution_status"] == "queued_for_reconciliation_worker"

    stale_update = client.patch(
        f"/api/v1/reconciliation-runs/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "running"},
    )
    assert stale_update.status_code == 409
    assert stale_update.get_json()["error"] == "version_conflict"

    from auth_rbac import AuthRBAC
    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-b",
            username="workflow-admin-b",
            tenant_id="tenant-b",
            roles=["admin"],
        ),
    }
    other_list = client.get("/api/v1/reconciliation-runs", headers=other_tenant_headers)
    other_detail = client.get(
        f"/api/v1/reconciliation-runs/{item['id']}",
        headers=other_tenant_headers,
    )
    assert other_list.status_code == 200
    assert other_list.get_json()["total"] == 0
    assert other_detail.status_code == 404


def test_approval_queue_is_read_only_scoped_and_limited_to_supported_reviews(workflow_client):
    client, app_module, headers = workflow_client
    from workflow_models import TenantWorkflowRecord

    with app_module.SessionLocal() as session:
        session.add_all([
            TenantWorkflowRecord(
                id="approval-settlement-a", tenant_id="tenant-a",
                domain="settlement_review", status="pending_review",
                title="Settlement variance review", description="Review statement variance",
                payload={"amount": "125.00"}, version=2,
                created_by="workflow-requester", updated_by="workflow-requester",
            ),
            TenantWorkflowRecord(
                id="approval-refund-a", tenant_id="tenant-a",
                domain="refund_reversal_request", status="requested",
                title="Refund review", description="Review refund request",
                payload={"amount": "25.00"}, version=1,
                created_by="workflow-requester", updated_by="workflow-requester",
            ),
            TenantWorkflowRecord(
                id="approval-investigation-a", tenant_id="tenant-a",
                domain="fraud_investigation", status="open",
                title="Investigation is not an approval", payload={},
                created_by="workflow-requester", updated_by="workflow-requester",
            ),
            TenantWorkflowRecord(
                id="approval-settlement-b", tenant_id="tenant-b",
                domain="settlement_review", status="pending_review",
                title="Other tenant review", payload={},
                created_by="user-b", updated_by="user-b",
            ),
        ])
        session.commit()

    response = client.get("/api/v1/approvals?page=1&per_page=10", headers=headers)
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 2
    assert {item["id"] for item in payload["items"]} == {
        "approval-settlement-a",
        "approval-refund-a",
    }
    assert all("payload" not in item for item in payload["items"])

    filtered = client.get("/api/v1/approvals?status=requested", headers=headers)
    assert filtered.status_code == 200
    assert [item["id"] for item in filtered.get_json()["items"]] == ["approval-refund-a"]

    invalid = client.get("/api/v1/approvals?status=approved", headers=headers)
    assert invalid.status_code == 400


def test_manual_match_proposals_are_idempotent_tenant_scoped_and_review_only(workflow_client):
    from datetime import datetime, timedelta, timezone
    from decimal import Decimal

    client, app_module, headers = workflow_client
    from action_audit import ActionAuditEntry
    from models import ExpectedLedgerEntry, IdempotencyRecord, ImportJob, ReconciliationMatch, Transaction
    from workflow_models import ManualMatchAssociation, TenantWorkflowRecord

    now = datetime.now(timezone.utc)
    with app_module.SessionLocal() as session:
        session.add_all([
            ImportJob(
                id="import-manual-a",
                tenant_id="tenant-a",
                source="expected_ledger",
                filename="ledger.csv",
                file_format="csv",
                object_key="tenant-a/import-manual-a.csv",
                status="completed",
            ),
            ImportJob(
                id="import-manual-b",
                tenant_id="tenant-b",
                source="expected_ledger",
                filename="other-ledger.csv",
                file_format="csv",
                object_key="tenant-b/import-manual-b.csv",
                status="completed",
            ),
            Transaction(
                id="txn-manual-a",
                trans_id="MPESA-MANUAL-A",
                tenant_id="tenant-a",
                trans_amount=Decimal("125.00"),
                msisdn="254700000000",
                business_short_code="600000",
                trans_time="20261125120000",
                raw_payload={},
                created_at=now,
            ),
            Transaction(
                id="txn-manual-c",
                trans_id="MPESA-MANUAL-C",
                tenant_id="tenant-a",
                trans_amount=Decimal("75.00"),
                msisdn="254700000004",
                business_short_code="600000",
                trans_time="20261125120100",
                raw_payload={},
                created_at=now,
            ),
            ReconciliationMatch(
                id="match-manual-a",
                tenant_id="tenant-a",
                transaction_id="MPESA-MANUAL-A",
                matched_record=None,
                matching_rules=["reference_exact"],
                match_score=Decimal("0"),
                match_timestamp=now,
                engine_version="test",
                status="UNMATCHED",
                processing_latency_ms=Decimal("1"),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-a",
                tenant_id="tenant-a",
                import_id="import-manual-a",
                row_number=1,
                expected_reference="ORDER-A",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000000",
                expected_at=now,
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-mismatch",
                tenant_id="tenant-a",
                import_id="import-manual-a",
                row_number=2,
                expected_reference="ORDER-MISMATCH",
                expected_amount=Decimal("124.00"),
                currency="KES",
                payer_phone="254700000002",
                expected_at=now,
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-b",
                tenant_id="tenant-b",
                import_id="import-manual-b",
                row_number=1,
                expected_reference="ORDER-B",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000001",
                expected_at=now,
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-out-of-window",
                tenant_id="tenant-a",
                import_id="import-manual-a",
                row_number=3,
                expected_reference="ORDER-TOO-FAR",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000003",
                expected_at=now + timedelta(days=2),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-c",
                tenant_id="tenant-a",
                import_id="import-manual-a",
                row_number=4,
                expected_reference="ORDER-C",
                expected_amount=Decimal("75.00"),
                currency="KES",
                payer_phone="254700000004",
                expected_at=now,
            ),
        ])
        session.commit()

    missing_key = client.post(
        "/api/v1/manual-match-proposals",
        headers=headers,
        json={
            "title": "Review manual match",
            "payload": {
                "transaction_id": "txn-manual-a",
                "expected_ledger_entry_id": "ledger-manual-a",
                "reason": "The source references identify the same order.",
            },
        },
    )
    assert missing_key.status_code == 400

    cross_tenant_evidence = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-cross-tenant"},
        json={
            "title": "Review other tenant evidence",
            "payload": {
                "transaction_id": "txn-manual-a",
                "expected_ledger_entry_id": "ledger-manual-b",
                "reason": "The source references identify the same order.",
            },
        },
    )
    assert cross_tenant_evidence.status_code == 404

    out_of_window = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-out-of-window"},
        json={
            "title": "Review out-of-window evidence",
            "payload": {
                "transaction_id": "txn-manual-a",
                "expected_ledger_entry_id": "ledger-manual-out-of-window",
                "reason": "The source references identify the same order.",
            },
        },
    )
    assert out_of_window.status_code == 409
    assert out_of_window.get_json()["error"] == "candidate_outside_window"

    body = {
        "title": "Review manual match",
        "description": "Compare the transaction with its ledger evidence.",
        "payload": {
            "transaction_id": "txn-manual-a",
            "expected_ledger_entry_id": "ledger-manual-a",
            "reason": "The source references identify the same order.",
        },
    }
    proposal_headers = {**headers, "Idempotency-Key": "manual-match-proposal-a"}
    created = client.post(
        "/api/v1/manual-match-proposals",
        headers=proposal_headers,
        json=body,
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["status"] == "pending_review"
    assert item["domain"] == "manual_match_proposal"
    assert item["payload"]["transaction_amount"] == "125.00"
    assert item["payload"]["transaction_created_at"] == now.isoformat()
    assert item["payload"]["expected_at"] == now.isoformat()
    assert "payer_phone" not in item["payload"]

    own_queue = client.get(
        "/api/v1/manual-match-proposals?status=pending_review",
        headers=headers,
    )
    own_detail = client.get(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=headers,
    )
    assert own_queue.status_code == own_detail.status_code == 200
    assert own_queue.get_json()["total"] == 1
    assert own_detail.get_json()["item"]["id"] == item["id"]

    organization_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["admin"],
        organization_id="organization-a",
    )
    organization_headers = {"Authorization": f"Bearer {organization_token}"}
    organization_queue = client.get(
        "/api/v1/manual-match-proposals",
        headers=organization_headers,
    )
    organization_detail = client.get(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=organization_headers,
    )
    assert organization_queue.status_code == organization_detail.status_code == 409
    assert organization_queue.get_json()["error"] == "organization_scope_unsupported"

    replay = client.post(
        "/api/v1/manual-match-proposals",
        headers=proposal_headers,
        json=body,
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    assert replay.get_json()["item"]["id"] == item["id"]

    conflict = client.post(
        "/api/v1/manual-match-proposals",
        headers=proposal_headers,
        json={
            **body,
            "payload": {
                **body["payload"],
                "reason": "Different proposal details for the same key.",
            },
        },
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"] == "idempotency_conflict"

    from auth_seed import seed_account

    seed_account(
        app_module.SessionLocal,
        user_id="workflow-admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-b",
            username="workflow-admin-b",
            tenant_id="tenant-b",
            roles=["admin"],
        ),
    }
    hidden = client.get(
        "/api/v1/manual-match-proposals",
        headers=other_tenant_headers,
    )
    hidden_detail = client.get(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=other_tenant_headers,
    )
    assert hidden.status_code == 200
    assert hidden_detail.status_code == 404
    assert hidden.get_json()["total"] == 0

    self_approval = client.patch(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=headers,
        json={
            "version": item["version"],
            "status": "approved",
            "transition_reason": "Evidence checked by the creator.",
        },
    )
    assert self_approval.status_code == 403

    seed_account(
        app_module.SessionLocal,
        user_id="workflow-reviewer-a",
        tenant_id="tenant-a",
        roles=["admin"],
    )
    reviewer_token = AuthRBAC.generate_token(
        user_id="workflow-reviewer-a",
        username="workflow-reviewer-a",
        tenant_id="tenant-a",
        roles=["admin", "operations"],
    )
    reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
    missing_reason = client.patch(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=reviewer_headers,
        json={"version": item["version"], "status": "approved"},
    )
    assert missing_reason.status_code == 400
    assert missing_reason.get_json()["error"] == "transition_reason_required"

    approved = client.patch(
        f"/api/v1/manual-match-proposals/{item['id']}",
        headers=reviewer_headers,
        json={
            "version": item["version"],
            "status": "approved",
            "transition_reason": "Amounts and reference evidence reviewed.",
        },
    )
    assert approved.status_code == 200
    assert approved.get_json()["item"]["status"] == "approved"
    assert approved.get_json()["item"]["payload"]["review_decision"] == "approved"
    assert approved.get_json()["item"]["payload"]["transition_reason"] == "Amounts and reference evidence reviewed."
    association_payload = approved.get_json()["item"]["payload"]["manual_association"]
    assert association_payload["transaction_id"] == "txn-manual-a"
    assert association_payload["expected_ledger_entry_id"] == "ledger-manual-a"
    assert association_payload["amount"] == "125.00"
    assert association_payload["currency"] == "KES"

    changed_evidence = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-changed-evidence"},
        json={
            "title": "Review manual match with mutable evidence",
            "payload": {
                "transaction_id": "txn-manual-c",
                "expected_ledger_entry_id": "ledger-manual-c",
                "reason": "The source references identify the same order.",
            },
        },
    )
    assert changed_evidence.status_code == 201
    changed_item = changed_evidence.get_json()["item"]
    with app_module.SessionLocal() as session:
        ledger_entry = session.query(ExpectedLedgerEntry).filter_by(id="ledger-manual-c").one()
        ledger_entry.expected_reference = "ORDER-C-UPDATED"
        session.commit()
    changed_evidence_approval = client.patch(
        f"/api/v1/manual-match-proposals/{changed_item['id']}",
        headers=reviewer_headers,
        json={
            "version": changed_item["version"],
            "status": "approved",
            "transition_reason": "The referenced evidence changed after submission.",
        },
    )
    assert changed_evidence_approval.status_code == 409
    assert changed_evidence_approval.get_json()["error"] == "proposal_evidence_mismatch"

    duplicate_association_proposal = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-already-associated"},
        json=body,
    )
    assert duplicate_association_proposal.status_code == 409
    assert duplicate_association_proposal.get_json()["error"] == "candidate_already_associated"
    candidates_after_approval = client.get(
        "/api/v1/manual-matching/candidates?transaction_id=txn-manual-a",
        headers=reviewer_headers,
    )
    assert candidates_after_approval.status_code == 200
    assert candidates_after_approval.get_json()["total"] == 0

    mismatch_proposal = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-mismatch"},
        json={
            "title": "Review mismatched manual candidate",
            "payload": {
                "transaction_id": "txn-manual-c",
                "expected_ledger_entry_id": "ledger-manual-mismatch",
                "reason": "The transaction and expected amount do not agree.",
            },
        },
    )
    assert mismatch_proposal.status_code == 201
    mismatch_item = mismatch_proposal.get_json()["item"]
    mismatch_approval = client.patch(
        f"/api/v1/manual-match-proposals/{mismatch_item['id']}",
        headers=reviewer_headers,
        json={
            "version": mismatch_item["version"],
            "status": "approved",
            "transition_reason": "Amount difference needs manual correction.",
        },
    )
    assert mismatch_approval.status_code == 409
    assert mismatch_approval.get_json()["error"] == "proposal_evidence_mismatch"

    with app_module.SessionLocal() as session:
        transaction = session.query(Transaction).filter_by(id="txn-manual-a").one()
        ledger_entry = session.query(ExpectedLedgerEntry).filter_by(id="ledger-manual-a").one()
        idempotency = session.query(IdempotencyRecord).filter_by(
            tenant_id="tenant-a",
            provider="manual-match-review",
            idempotency_key="manual-match-proposal-a",
        ).one()
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id=item["id"],
            action="configuration.updated",
        ).one()
        association = session.query(ManualMatchAssociation).filter_by(
            tenant_id="tenant-a",
            proposal_id=item["id"],
        ).one()
        engine_match = session.query(ReconciliationMatch).filter_by(
            tenant_id="tenant-a",
            transaction_id="MPESA-MANUAL-A",
        ).one()
        proposal = session.query(TenantWorkflowRecord).filter_by(id=item["id"]).one()
        assert transaction.trans_amount == Decimal("125.00")
        assert ledger_entry.expected_amount == Decimal("125.00")
        assert idempotency.response["item"]["id"] == item["id"]
        assert audit.details["review_decision"] == "approved"
        assert audit.details["manual_association_id"] == association.id
        assert association.created_by == "workflow-admin"
        assert association.reviewed_by == "workflow-reviewer-a"
        assert association.amount == "125.00"
        assert association.currency == "KES"
        assert engine_match.status == "UNMATCHED"
        assert proposal.version == 2


def test_support_request_submission_queues_notification_and_admin_queue_is_restricted(workflow_client, monkeypatch):
    client, app_module, headers = workflow_client
    import workflow_api
    from communications.models import CommunicationNotification, CommunicationOutboxEntry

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

    with app_module.SessionLocal() as session:
        requester = session.query(app_module.UserAccount).filter_by(
            id="workflow-admin",
            tenant_id="tenant-a",
        ).one()
        requester.email = "REQUESTER@EXAMPLE.COM"
        requester.attributes = {
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": "support-organization",
        }
        organization = app_module.Organization(
            id="support-organization",
            tenant_id="tenant-a",
            name="Support Tenant",
            slug="support-tenant",
            owner_user_id="workflow-admin",
            status="active",
            settings={},
        )
        session.add(organization)
        session.add(app_module.OrganizationMembership(
            id="membership-support-organization-workflow-admin",
            tenant_id="tenant-a",
            organization_id="support-organization",
            user_id="workflow-admin",
            role="owner",
            active=True,
        ))
        session.commit()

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
    with app_module.SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a",
            template_id="email.catalog.support_request_received",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert notification.recipient == "requester@example.com"
        assert notification.status == "queued"
        assert "We cannot sign in to the workspace." not in notification.metadata_json["text"]
        assert "PG-SUP-" in notification.metadata_json["text"]
        assert outbox.status == "pending"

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
    version = admin_queue.get_json()["items"][0]["version"]
    for status in (
        "triage",
        "in_progress",
        "needs_information",
        "in_progress",
        "needs_information",
        "in_progress",
        "resolved",
    ):
        updated = client.patch(
            f"/api/v1/admin/support-cases/{draft['id']}",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": status, "version": version},
        )
        assert updated.status_code == 200
        version = updated.get_json()["item"]["version"]
    with app_module.SessionLocal() as session:
        update_notifications = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a",
            template_id="email.catalog.support_request_updated",
        ).all()
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a",
            template_id="email.catalog.support_request_resolved",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert len(update_notifications) == 2
        assert all(item.recipient == "requester@example.com" for item in update_notifications)
        assert all(item.status == "queued" for item in update_notifications)
        assert all(
            "needs more information" in item.metadata_json["text"]
            for item in update_notifications
        )
        assert all(
            session.query(CommunicationOutboxEntry).filter_by(
                notification_id=item.id,
            ).one().status == "pending"
            for item in update_notifications
        )
        assert notification.recipient == "requester@example.com"
        assert notification.status == "queued"
        assert "marked this request resolved" in notification.metadata_json["text"]
        assert outbox.status == "pending"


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
    scheduled_item = scheduled.get_json()["item"]
    assert scheduled_item["status"] == "scheduled"
    schedule_list = client.get(
        "/api/v1/reconciliation-schedules?status=scheduled&q=Nightly",
        headers=headers,
    )
    assert schedule_list.status_code == 200
    assert schedule_list.get_json()["total"] == 1
    schedule_detail = client.get(
        f"/api/v1/reconciliation-schedules/{scheduled_item['id']}",
        headers=headers,
    )
    assert schedule_detail.status_code == 200
    disabled_schedule = client.patch(
        f"/api/v1/reconciliation-schedules/{scheduled_item['id']}",
        headers=headers,
        json={"version": scheduled_item["version"], "status": "disabled"},
    )
    assert disabled_schedule.status_code == 200
    assert disabled_schedule.get_json()["item"]["status"] == "disabled"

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
    listed = client.get(
        "/api/v1/matching-rules?status=draft&q=exact",
        headers=headers,
    )
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    detail = client.get(f"/api/v1/matching-rules/{item['id']}", headers=headers)
    assert detail.status_code == 200

    activated = client.patch(
        f"/api/v1/matching-rules/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "open"},
    )
    assert activated.status_code == 200
    assert activated.get_json()["item"]["version"] == item["version"] + 1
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
