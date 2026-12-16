import importlib
import io
import os
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from zoneinfo import ZoneInfo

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
        import report_exports

        stored_report_objects = {}

        class FakeReportStorage:
            objects = stored_report_objects

            def put_stream(self, object_key, content, content_type):
                content.seek(0)
                stored_report_objects[object_key] = content.read()

            def presign_get(self, object_key, *, expires_in):
                return f"https://private-storage.test/{object_key}?ttl={expires_in}"

            def delete(self, object_key):
                stored_report_objects.pop(object_key, None)

        monkeypatch.setattr(report_exports, "R2ObjectStore", FakeReportStorage)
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
                roles=["owner"], permissions=[], status="active", authorization_version=1,
            ))
            session.add(app_2.UserAccount(
                id="workflow-admin-b", tenant_id="tenant-b", username="workflow-admin-b",
                roles=["owner"], permissions=[], status="active", authorization_version=1,
            ))
            session.commit()
        seed_account(app_2.SessionLocal, user_id="workflow-admin", tenant_id="tenant-a", roles=["owner"])
        seed_account(app_2.SessionLocal, user_id="workflow-admin-b", tenant_id="tenant-b", roles=["owner"])
        token = AuthRBAC.generate_token(
            user_id="workflow-admin", username="workflow-admin", tenant_id="tenant-a", roles=["owner"]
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


def test_data_quality_summary_filters_and_activity_are_tenant_scoped(workflow_client):
    client, app_module, headers = workflow_client
    today = datetime.now(ZoneInfo("Africa/Nairobi")).date().isoformat()
    created = client.post(
        "/api/v1/data-quality-findings",
        headers=headers,
        json={
            "title": "Missing bank reference",
            "description": "A test finding with a persisted source and severity.",
            "payload": {
                "finding_code": "BANK_REFERENCE_MISSING",
                "severity": "high",
                "source_name": "Bank ledger",
            },
        },
    )
    assert created.status_code == 201
    first = created.get_json()["item"]
    second_created = client.post(
        "/api/v1/data-quality-findings",
        headers=headers,
        json={
            "title": "Import warning",
            "payload": {"severity": "warning", "source_name": "Bank import"},
        },
    )
    assert second_created.status_code == 201

    updated = client.patch(
        f"/api/v1/data-quality-findings/{first['id']}",
        headers=headers,
        json={"status": "triage", "version": first["version"]},
    )
    assert updated.status_code == 200

    summary = client.get("/api/v1/data-quality-findings/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.get_json()["summary"] == {
        "total": 2,
        "open": 1,
        "under_review": 1,
        "resolved": 0,
        "closed": 0,
    }
    assert summary.get_json()["source_options"] == ["Bank import", "Bank ledger"]
    assert summary.get_json()["time_zone"] == "Africa/Nairobi"

    filtered = client.get(
        "/api/v1/data-quality-findings"
        f"?q=BANK_REFERENCE&severity=high&source=Bank%20ledger&date_from={today}"
        f"&date_to={today}&sort_by=title&sort_order=asc",
        headers=headers,
    )
    assert filtered.status_code == 200
    assert filtered.get_json()["total"] == 1
    assert filtered.get_json()["items"][0]["id"] == first["id"]
    assert client.get(
        "/api/v1/data-quality-findings?severity=urgent",
        headers=headers,
    ).status_code == 400
    assert client.get(
        "/api/v1/data-quality-findings?date_from=2030-01-02&date_to=2029-01-01",
        headers=headers,
    ).status_code == 400

    history = client.get(
        f"/api/v1/data-quality-findings/{first['id']}/history",
        headers=headers,
    )
    assert history.status_code == 200
    assert history.get_json()["total"] == 2
    assert history.get_json()["items"][0]["operation"] == "created"
    assert history.get_json()["items"][-1]["to_status"] == "triage"
    assert "actor" not in history.get_json()["items"][-1]
    older_history = client.get(
        f"/api/v1/data-quality-findings/{first['id']}/history?page=2&per_page=1",
        headers=headers,
    )
    assert older_history.status_code == 200
    assert older_history.get_json()["items"][0]["operation"] == "created"
    assert older_history.get_json()["total"] == 2
    assert client.get(
        f"/api/v1/data-quality-findings/{first['id']}/history?page=1&per_page=invalid",
        headers=headers,
    ).status_code == 400

    with app_module.SessionLocal() as session:
        from workflow_models import TenantWorkflowRecord

        session.add(TenantWorkflowRecord(
            id="wf-tenant-b-history",
            tenant_id="tenant-b",
            domain="data_quality_finding",
            status="open",
            title="Other tenant finding",
            payload={},
            created_by="user-b",
            updated_by="user-b",
        ))
        session.commit()
    assert client.get(
        "/api/v1/data-quality-findings/wf-tenant-b-history/history",
        headers=headers,
    ).status_code == 404
    assert client.get(
        "/api/v1/data-quality-findings/summary",
        headers=headers,
    ).get_json()["summary"]["total"] == 2


def test_data_quality_date_filters_use_the_organization_timezone(workflow_client):
    client, app_module, headers = workflow_client
    with app_module.SessionLocal() as session:
        organization = session.query(app_module.Organization).filter_by(
            tenant_id="tenant-a",
        ).one()
        organization.settings = {
            **(organization.settings or {}),
            "time_zone": "America/Los_Angeles",
        }
        for record_id, created_at in (
            ("finding-before-local-day", datetime(2026, 12, 1, 7, 59, tzinfo=UTC)),
            ("finding-local-day-start", datetime(2026, 12, 1, 8, 0, tzinfo=UTC)),
            ("finding-local-day-end", datetime(2026, 12, 2, 7, 59, tzinfo=UTC)),
            ("finding-after-local-day", datetime(2026, 12, 2, 8, 0, tzinfo=UTC)),
        ):
            session.add(workflow_models.TenantWorkflowRecord(
                id=record_id,
                tenant_id="tenant-a",
                organization_id=organization.id,
                domain="data_quality_finding",
                status="open",
                title=record_id,
                payload={},
                created_by="workflow-admin",
                updated_by="workflow-admin",
                created_at=created_at,
                updated_at=created_at,
            ))
        session.commit()

    response = client.get(
        "/api/v1/data-quality-findings?date_from=2026-12-01&date_to=2026-12-01",
        headers=headers,
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["time_zone"] == "America/Los_Angeles"
    assert {item["id"] for item in payload["items"]} == {
        "finding-local-day-start",
        "finding-local-day-end",
    }

    summary = client.get("/api/v1/data-quality-findings/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.get_json()["time_zone"] == "America/Los_Angeles"


def test_quarantine_records_are_tenant_scoped_and_review_actions_are_audited(workflow_client):
    client, app_module, headers = workflow_client
    from action_audit import ActionAuditEntry
    from models import QuarantineRecord

    with app_module.SessionLocal() as session:
        session.add(QuarantineRecord(
            id="quarantine-tenant-a",
            tenant_id="tenant-a",
            provider_id="mpesa",
            source_type="mpesa",
            reason="invalid timestamp",
            failure_rule="transaction_timestamp_valid",
            payload={"TransID": "Q-1"},
            normalized_payload={"transaction_id": "Q-1"},
            payload_sha256="a" * 64,
            rejection_context={"quality_rule_version": "transaction-v2"},
        ))
        session.add(QuarantineRecord(
            id="quarantine-tenant-b",
            tenant_id="tenant-b",
            provider_id="mpesa",
            reason="private",
            failure_rule="reference_valid",
            payload={"TransID": "Q-2"},
            payload_sha256="b" * 64,
        ))
        session.commit()

    listed = client.get("/api/v1/quarantine-records", headers=headers)
    assert listed.status_code == 200
    assert listed.get_json()["total"] == 1
    assert listed.get_json()["items"][0]["quality_rule_version"] == "transaction-v2"

    rejected = client.post(
        "/api/v1/quarantine-records/quarantine-tenant-a/review",
        headers=headers,
        json={"action": "reject", "reason": "Confirmed invalid provider data."},
    )
    assert rejected.status_code == 200
    assert rejected.get_json()["item"]["status"] == "rejected"
    assert rejected.get_json()["item"]["reviewed_by"] == "workflow-admin"
    with app_module.SessionLocal() as session:
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a", resource_id="quarantine-tenant-a", action="quarantine.rejected",
        ).one()
        assert audit.details["reason"] == "Confirmed invalid provider data."

    cross_tenant = client.post(
        "/api/v1/quarantine-records/quarantine-tenant-b/review",
        headers=headers,
        json={"action": "reject", "reason": "Should not access this record."},
    )
    assert cross_tenant.status_code == 404


def test_quarantine_correction_must_pass_pinned_rules_before_reprocessing(workflow_client, monkeypatch):
    from types import SimpleNamespace
    from models import QuarantineRecord

    client, app_module, headers = workflow_client
    with app_module.SessionLocal() as session:
        session.add(app_module.Organization(
            id="quarantine-organization-a",
            tenant_id="tenant-a",
            name="Quarantine Organization",
            slug="quarantine-organization-a",
            owner_user_id="workflow-admin",
            status="active",
            settings={},
        ))
        session.add(QuarantineRecord(
            id="quarantine-review-a",
            tenant_id="tenant-a",
            organization_id="quarantine-organization-a",
            source_type="bank",
            source_import_id="import-a",
            source_record_number=2,
            quality_rule_version="batch-import-v1",
            provider_id="bank",
            reason="review required",
            failure_rule="VALIDATION_RULE_REVIEW",
            payload={"transaction_id": "tx-a", "amount": "0.00"},
            normalized_payload={"transaction_id": "tx-a", "amount": "0.00"},
            payload_sha256="c" * 64,
            rejection_context={"validation_rule_snapshots": [{
                "id": "positive-amount",
                "version": 3,
                "payload": {
                    "source": "bank",
                    "field": "amount",
                    "condition": "positive_decimal",
                    "severity": "review",
                },
            }]},
        ))
        session.commit()

    rejected_correction = client.post(
        "/api/v1/quarantine-records/quarantine-review-a/review",
        headers=headers,
        json={
            "action": "reprocess",
            "reason": "Corrected the amount after checking the source statement.",
            "corrected_payload": {"transaction_id": "tx-a", "amount": "0.00"},
        },
    )
    assert rejected_correction.status_code == 422
    assert rejected_correction.get_json()["error"] == "corrected_payload_fails_quality_rule"

    import event_store
    import pesaguard.modules.transactions.application.ingestion as ingestion_module

    class FakeIngestionService:
        def __init__(self, store):
            self.store = store

        def ingest(self, provider, payload, **kwargs):
            assert provider == "bank"
            assert kwargs["tenant_id"] == "tenant-a"
            assert kwargs["organization_id"] == "quarantine-organization-a"
            assert kwargs["source_job_id"] == "import-a"
            return SimpleNamespace(
                result=event_store.ProcessResult.STORED,
                envelope=SimpleNamespace(canonical=SimpleNamespace(transaction_id="canonical-tx-a")),
            )

    monkeypatch.setattr(event_store, "EventStore", lambda: object())
    monkeypatch.setattr(ingestion_module, "IngestionService", FakeIngestionService)
    reprocessed = client.post(
        "/api/v1/quarantine-records/quarantine-review-a/review",
        headers=headers,
        json={
            "action": "reprocess",
            "reason": "Corrected the amount after checking the source statement.",
            "corrected_payload": {
                "transaction_id": "tx-a",
                "provider_account_id": "account-a",
                "amount": "10.00",
                "currency": "KES",
                "transaction_time": "2026-12-05T12:00:00+03:00",
            },
        },
    )
    assert reprocessed.status_code == 200, reprocessed.get_json()
    item = reprocessed.get_json()["item"]
    assert item["status"] == "reprocessed"
    assert item["payload"] == {"transaction_id": "tx-a", "amount": "0.00"}
    assert item["correction_payload"]["amount"] == "10.00"
    assert item["reprocessed_transaction_id"] == "canonical-tx-a"


def test_organization_scoped_workflow_reads_hide_other_organizations(workflow_client):
    import report_exports

    from workflow_models import TenantWorkflowRecord

    client, app_module, _ = workflow_client
    from workflow_models import TenantWorkflowRecord

    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id="workflow-admin",
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": "organization-a",
        }
        session.add_all([
            app_module.Organization(
                id="organization-a",
                tenant_id="tenant-a",
                name="Organization A",
                slug="organization-a",
                owner_user_id="workflow-admin",
                status="active",
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
            ),
            app_module.Organization(
                id="organization-b",
                tenant_id="tenant-a",
                name="Organization B",
                slug="organization-b",
                status="active",
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
            ),
            app_module.OrganizationMembership(
                id="membership-organization-a-workflow-admin",
                tenant_id="tenant-a",
                organization_id="organization-a",
                user_id="workflow-admin",
                role="owner",
                active=True,
            ),
            TenantWorkflowRecord(
                id="finding-organization-a",
                tenant_id="tenant-a",
                organization_id="organization-a",
                domain="data_quality_finding",
                status="open",
                title="Organization A finding",
                payload={},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
            TenantWorkflowRecord(
                id="finding-organization-b",
                tenant_id="tenant-a",
                organization_id="organization-b",
                domain="data_quality_finding",
                status="open",
                title="Organization B finding",
                payload={},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
        ])
        for suffix, shortcode in (("a", "600011"), ("b", "600012")):
            organization_id = f"organization-{suffix}"
            provider_id = f"provider-{suffix}"
            session.add(app_module.PaymentProvider(
                id=provider_id,
                tenant_id="tenant-a",
                organization_id=organization_id,
                name=f"Provider {suffix}",
                provider_type="mpesa",
                status="active",
            ))
            session.add(app_module.MpesaIntegration(
                id=f"integration-{suffix}",
                tenant_id="tenant-a",
                organization_id=organization_id,
                provider_id=provider_id,
                account_type="PAYBILL",
                environment="sandbox",
                shortcode=shortcode,
                status="active",
            ))
            session.add(app_module.Transaction(
                id=f"transaction-{suffix}",
                trans_id=f"MPESA-ORG-{suffix.upper()}",
                tenant_id="tenant-a",
                organization_id=organization_id,
                provider_account_id=shortcode,
                provider="mpesa",
                trans_amount=Decimal("125.00"),
                currency="KES",
                msisdn="254700000001",
                business_short_code=shortcode,
                trans_time="20261201090000",
                raw_payload={},
                status="RECEIVED",
                lifecycle_stage="STORED",
            ))
        session.commit()

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="organization-a",
    )
    scoped_headers = {"Authorization": f"Bearer {scoped_token}"}
    listed = client.get("/api/v1/data-quality-findings", headers=scoped_headers)
    assert listed.status_code == 200, listed.get_json()
    assert [item["id"] for item in listed.get_json()["items"]] == [
        "finding-organization-a"
    ]
    assert client.get(
        "/api/v1/data-quality-findings/finding-organization-b",
        headers=scoped_headers,
    ).status_code == 404
    summary = client.get(
        "/api/v1/data-quality-findings/summary",
        headers=scoped_headers,
    )
    assert summary.status_code == 200
    assert summary.get_json()["summary"]["total"] == 1
    assert client.get(
        "/api/v1/data-quality-findings/finding-organization-b/history",
        headers=scoped_headers,
    ).status_code == 404
    trends = client.get(
        "/api/v1/analytics/data-quality-trends?days=7",
        headers=scoped_headers,
    )
    assert trends.status_code == 200
    assert trends.get_json()["total_findings"] == 1
    report = client.post(
        "/api/v1/report-runs",
        headers=scoped_headers,
        json={"title": "Organization transaction summary", "payload": {"report_type": "transactions"}},
    )
    assert report.status_code == 201
    queued = report.get_json()["item"]
    assert queued["status"] == "queued"
    assert queued["payload"]["download_endpoint"] is None
    assert not report_exports.R2ObjectStore.objects
    assert report_exports.process_queued_report_runs(app_module.SessionLocal)["completed"] == 1
    report_item = client.get(f"/api/v1/report-runs/{queued['id']}", headers=scoped_headers).get_json()["item"]
    assert report_item["payload"]["result"]["row_count"] == 1
    assert report_item["payload"]["result"]["recorded_amount_by_currency"] == {
        "KES": "125.00"
    }
    assert report_item["status"] == "completed"
    assert report_item["payload"]["period_start"]
    assert report_item["payload"]["period_end"]
    assert report_item["payload"]["artifact"]["row_count"] == 1
    assert "object_key" not in report_item["payload"]["artifact"]
    assert report_item["payload"]["download_endpoint"] == (
        f"/api/v1/report-runs/{report_item['id']}/download"
    )
    download = client.get(report_item["payload"]["download_endpoint"], headers=scoped_headers)
    assert download.status_code == 200
    assert download.get_json()["download_url"].startswith("https://private-storage.test/")
    from action_audit import ActionAuditEntry
    with app_module.SessionLocal() as session:
        persisted_report = session.get(TenantWorkflowRecord, report_item["id"])
        object_key = persisted_report.payload["artifact_object_key"]
        report_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id=report_item["id"],
            action="report.generated",
        ).one()
        link_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id=report_item["id"],
            action="report.download_link_issued",
        ).one()
        assert report_audit.details["filters"] == {}
        assert report_audit.details["period_start"] == report_item["payload"]["period_start"]
        assert link_audit.details["format"] == "csv"
    report_csv = report_exports.R2ObjectStore.objects[object_key].decode("utf-8")
    assert "MPESA-ORG-A" in report_csv
    assert "MPESA-ORG-B" not in report_csv
    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-b",
            username="workflow-admin-b",
            tenant_id="tenant-b",
            roles=["owner"],
        )
    }
    assert client.get(
        f"/api/v1/report-runs/{report_item['id']}/download",
        headers=other_tenant_headers,
    ).status_code == 404


def test_report_run_rejects_unsupported_filters_and_naive_periods(workflow_client):
    client, _, headers = workflow_client
    unsupported_filter = client.post(
        "/api/v1/report-runs",
        headers=headers,
        json={
            "title": "Tampered report",
            "payload": {
                "report_type": "transactions",
                "filters": {"organization_id": "tenant-b"},
            },
        },
    )
    assert unsupported_filter.status_code == 400
    naive_timestamp = client.post(
        "/api/v1/report-runs",
        headers=headers,
        json={
            "title": "Invalid period",
            "payload": {
                "report_type": "transactions",
                "period_start": "2026-01-01T00:00:00",
            },
        },
    )
    assert naive_timestamp.status_code == 400


def test_report_retry_reuses_queue_record_and_signs_only_remaining_lifetime(workflow_client, monkeypatch):
    import report_exports
    import workflow_api
    from workflow_models import TenantWorkflowRecord

    client, app_module, headers = workflow_client
    headers = {**headers, "Idempotency-Key": "report-retry"}
    body = {"title": "Queued CSV", "payload": {"report_type": "reconciliation_summary"}}
    created = client.post("/api/v1/report-runs", headers=headers, json=body)
    assert created.status_code == 201
    run_id = created.get_json()["item"]["id"]
    replay = client.post("/api/v1/report-runs", headers=headers, json=body)
    assert replay.status_code == 200
    assert replay.get_json()["item"]["id"] == run_id
    assert client.post(
        "/api/v1/report-runs", headers=headers, json={**body, "title": "Other CSV"},
    ).status_code == 409
    assert report_exports.process_queued_report_runs(app_module.SessionLocal)["completed"] == 1

    instant = datetime(2026, 12, 7, 12, tzinfo=UTC)
    with app_module.SessionLocal() as session:
        record = session.get(TenantWorkflowRecord, run_id)
        record.payload = {
            **record.payload,
            "artifact": {**record.payload["artifact"], "expires_at": (instant + timedelta(seconds=23)).isoformat()},
        }
        session.commit()

    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return instant.astimezone(tz)

    monkeypatch.setattr(workflow_api, "datetime", FrozenClock)
    download = client.get(f"/api/v1/report-runs/{run_id}/download", headers=headers)
    assert download.status_code == 200
    assert download.get_json()["download_url"].endswith("?ttl=23")
    assert download.get_json()["expires_at"] == (instant + timedelta(seconds=23)).isoformat()


def test_expired_report_artifacts_are_not_downloadable_and_are_deleted(workflow_client):
    import report_exports
    from workflow_models import TenantWorkflowRecord

    client, app_module, headers = workflow_client
    created = client.post(
        "/api/v1/report-runs",
        headers=headers,
        json={
            "title": "Expiring report",
            "payload": {"report_type": "reconciliation_summary"},
        },
    )
    assert created.status_code == 201
    report_id = created.get_json()["item"]["id"]
    assert report_exports.process_queued_report_runs(app_module.SessionLocal)["completed"] == 1
    with app_module.SessionLocal() as session:
        record = session.get(TenantWorkflowRecord, report_id)
        object_key = record.payload["artifact_object_key"]
        record.payload = {
            **record.payload,
            "artifact": {
                **record.payload["artifact"],
                "expires_at": "2020-01-01T00:00:00+00:00",
            },
        }
        session.commit()

    response = client.get(
        f"/api/v1/report-runs/{report_id}/download",
        headers=headers,
    )
    assert response.status_code == 410
    with app_module.SessionLocal() as session:
        record = session.get(TenantWorkflowRecord, report_id)
        assert record.status == "expired"
    assert object_key in report_exports.R2ObjectStore.objects

    from report_exports import expire_report_artifacts
    stats = expire_report_artifacts(
        app_module.SessionLocal,
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert stats["deleted"] == 1
    assert object_key not in report_exports.R2ObjectStore.objects


def test_reconciliation_sources_filter_accounts_and_imports_by_organization(workflow_client):
    _, app_module, _ = workflow_client
    from reconciliation_sources import (
        list_reconciliation_sources,
        validate_reconciliation_selection,
    )

    start_at = datetime(2026, 10, 18, 0, 0, tzinfo=UTC)
    end_at = datetime(2026, 10, 18, 0, 5, tzinfo=UTC)
    with app_module.SessionLocal() as session:
        for suffix, shortcode in (
            ("a", "600001"),
            ("b", "600002"),
        ):
            tenant_id = "tenant-a"
            organization_id = f"reconciliation-organization-{suffix}"
            session.add(app_module.Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=f"Reconciliation Organization {suffix}",
                slug=f"reconciliation-organization-{suffix}",
                owner_user_id="workflow-admin",
                status="active",
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
            ))
            session.flush()
            provider_id = f"reconciliation-provider-{suffix}"
            session.add(app_module.PaymentProvider(
                id=provider_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                name=f"Provider {suffix}",
                provider_type="mpesa",
                status="active",
            ))
            session.add(app_module.MpesaIntegration(
                id=f"reconciliation-integration-{suffix}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_id=provider_id,
                account_type="PAYBILL",
                environment="sandbox",
                shortcode=shortcode,
                status="active",
            ))
            session.add(app_module.ImportJob(
                id=f"reconciliation-ledger-{suffix}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                source="expected_ledger",
                filename=f"ledger-{suffix}.csv",
                file_format="csv",
                object_key=f"tenant-a/reconciliation-ledger-{suffix}.csv",
                status="completed",
                records_received=1,
                records_valid=1,
            ))
            session.add(app_module.Transaction(
                id=f"reconciliation-transaction-{suffix}",
                trans_id=f"MPESA-ORG-{suffix.upper()}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_account_id=shortcode,
                provider="mpesa",
                trans_amount=Decimal("125.00"),
                currency="KES",
                msisdn="254700000001",
                business_short_code=shortcode,
                trans_time="20261018003000",
                raw_payload={},
                status="RECEIVED",
                lifecycle_stage="STORED",
                created_at=start_at,
            ))
        session.commit()

        sources = list_reconciliation_sources(
            session,
            "tenant-a",
            organization_id="reconciliation-organization-a",
            start_at=start_at,
            end_at=end_at,
        )
        validation = validate_reconciliation_selection(
            session,
            "tenant-a",
            {
                "start_at": start_at.isoformat(),
                "end_at": end_at.isoformat(),
                "provider_account_id": "600001",
                "expected_ledger_import_id": "reconciliation-ledger-b",
            },
            organization_id="reconciliation-organization-a",
        )

    assert [source["provider_account_id"] for source in sources["mpesa_sources"]] == [
        "600001"
    ]
    assert [dataset["import_id"] for dataset in sources["internal_datasets"]] == [
        "reconciliation-ledger-a"
    ]
    assert "internal_dataset_not_found" in {
        error["code"] for error in validation["errors"]
    }


def test_analyst_and_auditor_report_generation_is_scoped_from_workflow_updates(workflow_client):
    client, app_module, _ = workflow_client
    with app_module.SessionLocal() as session:
        session.add_all([
            app_module.UserAccount(
                id="workflow-analyst",
                tenant_id="tenant-a",
                username="workflow-analyst",
                roles=["analyst"],
                permissions=[],
                status="active",
            ),
            app_module.UserAccount(
                id="workflow-auditor",
                tenant_id="tenant-a",
                username="workflow-auditor",
                roles=["auditor"],
                permissions=[],
                status="active",
            ),
        ])
        session.commit()
    seed_account(app_module.SessionLocal, user_id="workflow-analyst", tenant_id="tenant-a", roles=["analyst"])
    seed_account(app_module.SessionLocal, user_id="workflow-auditor", tenant_id="tenant-a", roles=["auditor"])
    analyst_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-analyst",
            username="workflow-analyst",
            tenant_id="tenant-a",
            roles=["analyst"],
            organization_id="org-tenant-a",
        )
    }
    auditor_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-auditor",
            username="workflow-auditor",
            tenant_id="tenant-a",
            roles=["auditor"],
            organization_id="org-tenant-a",
        )
    }

    analyst_report = client.post(
        "/api/v1/report-runs",
        headers=analyst_headers,
        json={"title": "Analyst transaction report", "payload": {"report_type": "transactions"}},
    )
    auditor_report = client.post(
        "/api/v1/report-runs",
        headers=auditor_headers,
        json={"title": "Auditor transaction report", "payload": {"report_type": "transactions"}},
    )
    analyst_reconciliation = client.post(
        "/api/v1/reconciliation-runs",
        headers=analyst_headers,
        json={"title": "Analyst reconciliation request", "payload": {}},
    )
    auditor_reconciliation = client.post(
        "/api/v1/reconciliation-runs",
        headers=auditor_headers,
        json={"title": "Auditor reconciliation request", "payload": {}},
    )

    assert analyst_report.status_code == 201
    assert auditor_report.status_code == 201
    assert analyst_reconciliation.status_code == 400
    assert analyst_reconciliation.get_json()["error"] == "invalid_idempotency_key"
    assert auditor_reconciliation.status_code == 403
    report_id = analyst_report.get_json()["item"]["id"]
    from workflow_models import TenantWorkflowRecord
    reconciliation_id = "workflow-reconciliation-for-update"
    with app_module.SessionLocal() as session:
        session.add(TenantWorkflowRecord(
            id=reconciliation_id,
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            domain="reconciliation_run",
            status="requested",
            title="Existing reconciliation",
            payload={},
            created_by="workflow-admin",
            updated_by="workflow-admin",
        ))
        session.commit()
    assert client.patch(
        f"/api/v1/report-runs/{report_id}",
        headers=auditor_headers,
        json={"version": 1, "status": "cancelled"},
    ).status_code == 403
    cancellation = client.patch(
        f"/api/v1/reconciliation-runs/{reconciliation_id}",
        headers=analyst_headers,
        json={"version": 1, "status": "cancelled"},
    )
    assert cancellation.status_code == 200
    assert cancellation.get_json()["item"]["status"] == "cancelled"


def test_analyst_can_add_investigation_notes_but_auditor_cannot(workflow_client):
    client, app_module, owner_headers = workflow_client
    analyst_id = f"note-analyst-{uuid.uuid4().hex[:8]}"
    auditor_id = f"note-auditor-{uuid.uuid4().hex[:8]}"
    seed_account(
        app_module.SessionLocal,
        user_id=analyst_id,
        tenant_id="tenant-a",
        roles=["analyst"],
    )
    seed_account(
        app_module.SessionLocal,
        user_id=auditor_id,
        tenant_id="tenant-a",
        roles=["auditor"],
    )
    analyst_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id=analyst_id,
            username=analyst_id,
            tenant_id="tenant-a",
            roles=["analyst"],
        )
    }
    auditor_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id=auditor_id,
            username=auditor_id,
            tenant_id="tenant-a",
            roles=["auditor"],
        )
    }
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=owner_headers,
        json={
            "title": "Investigation note permission test",
            "description": "Case for role-specific investigation notes.",
            "payload": {"evidence": []},
        },
    )
    assert created.status_code == 201
    case_id = created.get_json()["item"]["id"]

    analyst_note = client.post(
        f"/api/v1/fraud-investigations/{case_id}/evidence",
        headers=analyst_headers,
        json={"evidence": {"type": "investigation_note", "note": "Reviewed source transaction details."}},
    )
    auditor_note = client.post(
        f"/api/v1/fraud-investigations/{case_id}/evidence",
        headers=auditor_headers,
        json={"evidence": {"type": "investigation_note", "note": "This must remain read-only."}},
    )

    assert analyst_note.status_code == 201, analyst_note.get_json()
    assert analyst_note.get_json()["item"]["payload"]["evidence"][0]["note"] == (
        "Reviewed source transaction details."
    )
    assert auditor_note.status_code == 403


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
        session.add_all([
            app_module.OrganizationMembership(
                id="membership-org-tenant-a-risk-investigator-a",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                user_id="risk-investigator-a",
                role="analyst",
                active=True,
            ),
            app_module.OrganizationMembership(
                id="membership-org-tenant-a-risk-investigator-a2",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                user_id="risk-investigator-a2",
                role="analyst",
                active=True,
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
    assert case["payload"]["assigned_investigator_user_id"] == "workflow-admin"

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
        json={
            "status": "resolved",
            "resolution_outcome": "inconclusive",
            "transition_reason": "Investigation review is complete and evidence is recorded.",
            "version": reassigned.get_json()["item"]["version"],
        },
    )
    assert resolved.status_code == 200
    assert resolved.get_json()["item"]["payload"]["resolution_outcome"] == "inconclusive"
    assert len(resolved.get_json()["item"]["payload"]["resolution_history"]) == 1

    from communications.models import CommunicationNotification, CommunicationOutboxEntry

    with app_module.SessionLocal() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a",
        ).all()
        catalog_notifications = [
            notification for notification in notifications
            if notification.template_id in {
                "email.catalog.investigation_case_created",
                "email.catalog.investigation_case_reassigned",
                "email.catalog.investigation_case_updated",
                "email.catalog.investigation_case_resolved",
            }
        ]
        assert {notification.template_id for notification in catalog_notifications} == {
            "email.catalog.investigation_case_created",
            "email.catalog.investigation_case_reassigned",
            "email.catalog.investigation_case_updated",
            "email.catalog.investigation_case_resolved",
        }
        assert len(catalog_notifications) == 9
        assert {
            notification.recipient
            for notification in catalog_notifications
        } == {"risk@example.com", "risk-two@example.com"}
        created_notifications = [
            notification for notification in catalog_notifications
            if notification.template_id == "email.catalog.investigation_case_created"
        ]
        assert len(created_notifications) == 2
        assert all(
            "Assigned to the case creator" in notification.metadata_json["text"]
            for notification in created_notifications
        )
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

    from workflow_models import TenantWorkflowRecord
    with app_module.SessionLocal() as session:
        session.add(TenantWorkflowRecord(
            id="completed-reconciliation-immutable",
            tenant_id="tenant-a",
            organization_id="tenant-a-organization",
            domain="reconciliation_run",
            status="completed",
            title="Completed run",
            payload={"input_scope": {"transaction_count": 1}},
            created_by="workflow-admin",
            updated_by="workflow-admin",
        ))
        session.commit()
    immutable_update = client.patch(
        "/api/v1/reconciliation-runs/completed-reconciliation-immutable",
        headers=headers,
        json={"version": 1, "payload": {"input_scope": {"transaction_count": 2}}},
    )
    assert immutable_update.status_code == 409
    assert immutable_update.get_json()["error"] == "completed_reconciliation_immutable"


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
    from models import ExpectedLedgerEntry, ReconciliationMatch
    from workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord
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
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
            ))
            session.add(app_module.OrganizationMembership(
                id=f"{organization_id}-{user_id}-membership",
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=user_id,
                role="owner",
                active=True,
            ))
        session.flush()
        session.add(app_module.PaymentProvider(
            id="tenant-a-provider",
            tenant_id="tenant-a",
            organization_id="tenant-a-organization",
            name="Tenant A provider",
            provider_type="mpesa",
            status="active",
        ))
        session.add(app_module.PaymentProvider(
            id="tenant-a-provider-b",
            tenant_id="tenant-a",
            organization_id="tenant-a-organization",
            name="Tenant A secondary provider",
            provider_type="mpesa",
            status="active",
        ))
        session.add(app_module.MpesaIntegration(
            id="tenant-a-integration",
            tenant_id="tenant-a",
            organization_id="tenant-a-organization",
            provider_id="tenant-a-provider",
            account_type="PAYBILL",
            environment="sandbox",
            shortcode="600001",
            status="active",
        ))
        session.add(app_module.MpesaIntegration(
            id="tenant-a-integration-b",
            tenant_id="tenant-a",
            organization_id="tenant-a-organization",
            provider_id="tenant-a-provider-b",
            account_type="BUY_GOODS",
            environment="sandbox",
            shortcode="600002",
            status="active",
        ))
        reconciliation_period = datetime(2026, 10, 18, 0, 3, tzinfo=UTC)
        session.add_all([
            app_module.ImportJob(
                id="ledger-import-a",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
                source="expected_ledger",
                filename="tenant-a-ledger.csv",
                file_format="csv",
                object_key="tenant-a/imports/tenant-a-ledger.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
            ),
            app_module.ImportJob(
                id="ledger-import-b",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
                source="expected_ledger",
                filename="tenant-a-ledger-b.csv",
                file_format="csv",
                object_key="tenant-a/imports/tenant-a-ledger-b.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
            ),
            ExpectedLedgerEntry(
                id="ledger-entry-a",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
                import_id="ledger-import-a",
                row_number=1,
                expected_reference="LEDGER-A",
                expected_reference_normalized="ledger-a",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000001",
                expected_at=reconciliation_period,
                due_at=reconciliation_period,
            ),
            ExpectedLedgerEntry(
                id="ledger-entry-b",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
                import_id="ledger-import-b",
                row_number=1,
                expected_reference="LEDGER-B",
                expected_reference_normalized="ledger-b",
                expected_amount=Decimal("75.00"),
                currency="KES",
                payer_phone="254700000002",
                expected_at=reconciliation_period,
                due_at=reconciliation_period,
            ),
            app_module.Transaction(
                id="reconciliation-txn-a",
                trans_id="MPESA-RUN-A",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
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
            app_module.Transaction(
                id="reconciliation-txn-b",
                trans_id="MPESA-RUN-B",
                tenant_id="tenant-a",
                organization_id="tenant-a-organization",
                provider_account_id="600002",
                provider="mpesa",
                trans_amount=Decimal("75.00"),
                currency="KES",
                msisdn="254700000002",
                business_short_code="600002",
                trans_time="20261018003000",
                raw_payload={"TransID": "MPESA-RUN-B"},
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
            app_module.ProcessedTransaction(
                id="reconciliation-processed-b",
                daraja_trans_id="MPESA-RUN-B",
                tenant_id="tenant-a",
                provider_account_id="600002",
                status="received",
                reconciliation_status="pending",
                received_at=reconciliation_period,
            ),
        ])
        session.commit()

    from auth_rbac import AuthRBAC

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="tenant-a-organization",
    )
    headers = {"Authorization": f"Bearer {scoped_token}"}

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
    assert item["payload"]["input_scope"]["organization_id"] == "tenant-a-organization"
    assert item["payload"]["input_scope"]["transaction_count"] == 1
    assert item["payload"]["input_scope"]["expected_ledger_entry_count"] == 1
    assert len(item["payload"]["input_scope"]["expected_ledger_sha256"]) == 64
    from workflow_models import ReconciliationBatchRunItem
    with app_module.SessionLocal() as session:
        assert session.query(ReconciliationBatchRunItem).filter_by(
            tenant_id="tenant-a", run_id=item["id"]
        ).count() == 1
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

    schedule = client.post(
        "/api/v1/reconciliation-schedules",
        headers=headers,
        json={
            "title": "Weekly scoped reconciliation",
            "payload": {
                "cadence": "weekly",
                "schedule_time": "09:00",
                "start_date": "2026-10-19",
                "weekdays": [1, 3],
                "timezone": "Africa/Nairobi",
                "enabled": True,
                "provider_account_id": "600002",
                "expected_ledger_import_id": "ledger-import-b",
                "lookback_days": 90,
                "matching_configuration": {"date_tolerance_days": 0},
            },
        },
    )
    assert schedule.status_code == 201, schedule.get_json()
    assert schedule.get_json()["item"]["payload"]["cadence"] == "weekly"
    assert schedule.get_json()["item"]["payload"]["schedule_time"] == "09:00"
    assert schedule.get_json()["item"]["payload"]["weekdays"] == [1, 3]
    assert isinstance(schedule.get_json()["item"]["payload"]["next_run_at"], str)
    assert schedule.get_json()["item"]["payload"]["matching_configuration"] == {
        "date_tolerance_days": 0,
        "amount_tolerance": "exact",
        "reference_normalization": "trim_case_insensitive",
        "duplicate_handling": "flag",
        "partial_matching": "preserve_unresolved",
    }
    schedule_run_headers = {
        **headers,
        "Idempotency-Key": "scheduled-run-now-test",
    }
    schedule_run = client.post(
        "/api/v1/reconciliation-runs",
        headers=schedule_run_headers,
        json={
            "title": "Run scheduled reconciliation now",
            "payload": {"schedule_id": schedule.get_json()["item"]["id"]},
        },
    )
    assert schedule_run.status_code == 201, schedule_run.get_json()
    assert schedule_run.get_json()["item"]["payload"]["schedule_id"] == schedule.get_json()["item"]["id"]
    schedule_run_replay = client.post(
        "/api/v1/reconciliation-runs",
        headers=schedule_run_headers,
        json={
            "title": "Run scheduled reconciliation now",
            "payload": {"schedule_id": schedule.get_json()["item"]["id"]},
        },
    )
    assert schedule_run_replay.status_code == 200
    assert schedule_run_replay.get_json()["idempotent_replay"] is True
    assert schedule_run_replay.get_json()["item"]["id"] == schedule_run.get_json()["item"]["id"]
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

    listed_by_id = client.get(
        f"/api/v1/reconciliation-runs?page=1&per_page=10&status=requested&q={item['id']}",
        headers=headers,
    )
    assert listed_by_id.status_code == 200
    assert listed_by_id.get_json()["total"] == 1
    assert listed_by_id.get_json()["items"][0]["id"] == item["id"]

    detail = client.get(f"/api/v1/reconciliation-runs/{item['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.get_json()["item"]["payload"]["execution_status"] == "queued_for_reconciliation_worker"

    queued = client.patch(
        f"/api/v1/reconciliation-runs/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "queued"},
    )
    assert queued.status_code == 409
    assert queued.get_json()["error"] == "worker_managed_reconciliation_status"

    stale_update = client.patch(
        f"/api/v1/reconciliation-runs/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "completed"},
    )
    assert stale_update.status_code == 409
    assert stale_update.get_json()["error"] == "worker_managed_reconciliation_status"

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

    with app_module.SessionLocal() as session:
        run = session.get(TenantWorkflowRecord, item["id"])
        assert run is not None
        batch_item = session.query(ReconciliationBatchRunItem).filter_by(
            tenant_id="tenant-a",
            run_id=item["id"],
        ).one()
        batch_item.status = "completed"
        batch_item.completed_at = datetime.now(UTC)
        run.status = "completed"
        run.updated_at = datetime.now(UTC)
        run_payload = dict(run.payload)
        run_payload.update({
            "execution_status": "completed",
            "started_at": datetime.now(UTC).isoformat(),
            "completed_at": datetime.now(UTC).isoformat(),
            "results": {
                "source_records": 1,
                "matched": 0,
                "unmatched": 1,
                "discrepancies": 0,
                "partial_matches": 0,
                "considered": 1,
                "match_rate": 0,
            },
        })
        run.payload = run_payload
        session.add(ReconciliationMatch(
            id="run-result-a",
            tenant_id="tenant-a",
            reconciliation_run_id=item["id"],
            transaction_id="MPESA-RUN-A",
            matched_record=None,
            matching_rules=["reference_exact"],
            match_score=Decimal("0"),
            match_timestamp=datetime.now(UTC),
            engine_version="test-v1",
            status="UNMATCHED",
            processing_latency_ms=Decimal("12.5"),
        ))
        session.commit()

    from zoneinfo import ZoneInfo

    run_date = datetime.fromisoformat(item["created_at"]).astimezone(
        ZoneInfo("Africa/Nairobi"),
    ).date().isoformat()
    filtered_runs = client.get(
        "/api/v1/reconciliation-runs"
        "?status=completed&run_type=batch&source=600001"
        "&min_match_rate=0&max_match_rate=0&with_exceptions=false"
        f"&date_from={run_date}&date_to={run_date}"
        "&sort_by=started_at&sort_order=asc",
        headers=headers,
    )
    assert filtered_runs.status_code == 200
    filtered_payload = filtered_runs.get_json()
    assert filtered_payload["total"] == 1
    assert filtered_payload["summary"] == {
        "total_runs": 1,
        "pending_runs": 0,
        "queued_runs": 0,
        "completed_runs": 1,
        "running_runs": 0,
        "failed_runs": 0,
        "cancelled_runs": 0,
        "runs_with_exceptions": 0,
        "transactions_processed": 1,
        "match_rate": 0.0,
        "unmatched_value_kes": "125.00",
    }
    assert filtered_payload["filters"]["available_sources"] == ["600001", "600002"]

    invalid_filters = (
        "?min_match_rate=101",
        "?date_from=2026-12-31&date_to=2026-12-01",
        "?with_exceptions=yes",
        "?sort_by=created_at&sort_order=sideways",
    )
    for query in invalid_filters:
        response = client.get(f"/api/v1/reconciliation-runs{query}", headers=headers)
        assert response.status_code == 400

    filtered_results = client.get(
        f"/api/v1/reconciliation-runs/{item['id']}/results"
        "?status=UNMATCHED&q=MPESA-RUN-A&page=1&per_page=1",
        headers=headers,
    )
    assert filtered_results.status_code == 200
    assert filtered_results.get_json()["total"] == 1
    invalid_results = client.get(
        f"/api/v1/reconciliation-runs/{item['id']}/results?status=INVALID",
        headers=headers,
    )
    assert invalid_results.status_code == 400

    run_results = client.get(
        f"/api/v1/reconciliation-runs/{item['id']}/results",
        headers=headers,
    )
    assert run_results.status_code == 200
    result_payload = run_results.get_json()
    assert result_payload["total"] == 1
    assert result_payload["items"][0]["transaction_reference"] == "MPESA-RUN-A"
    assert result_payload["items"][0]["amount"] == "125.00"
    assert result_payload["summary"]["unmatched_value_kes"] == "125.00"
    hidden_results = client.get(
        f"/api/v1/reconciliation-runs/{item['id']}/results",
        headers=other_tenant_headers,
    )
    assert hidden_results.status_code == 404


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
                organization_id="org-tenant-a", owner_user_id="workflow-admin",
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
        session.add(app_module.Organization(
            id="organization-a",
            tenant_id="tenant-a",
            name="Organization A",
            slug="organization-a",
            owner_user_id="workflow-admin",
            status="active",
            settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
        ))
        session.add(app_module.OrganizationMembership(
            id="organization-a-workflow-admin",
            tenant_id="tenant-a",
            organization_id="organization-a",
            user_id="workflow-admin",
            role="owner",
            active=True,
        ))
        account = session.query(app_module.UserAccount).filter_by(
            id="workflow-admin",
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            **(account.attributes or {}),
            "organization_id": "organization-a",
        }
        session.add_all([
            ImportJob(
                id="import-manual-a",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                source="expected_ledger",
                filename="ledger.csv",
                file_format="csv",
                object_key="tenant-a/import-manual-a.csv",
                status="completed",
            ),
            ImportJob(
                id="import-manual-b",
                tenant_id="tenant-b",
                organization_id="org-tenant-b",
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
                organization_id="org-tenant-a",
                provider_account_id="600000",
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
                organization_id="org-tenant-a",
                provider_account_id="600000",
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
                organization_id="org-tenant-a",
                import_id="import-manual-a",
                row_number=1,
                expected_reference="ORDER-A",
                expected_reference_normalized="ORDER-A",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000000",
                expected_at=now,
                due_at=now.date(),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-mismatch",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                import_id="import-manual-a",
                row_number=2,
                expected_reference="ORDER-MISMATCH",
                expected_reference_normalized="ORDER-MISMATCH",
                expected_amount=Decimal("124.00"),
                currency="KES",
                payer_phone="254700000002",
                expected_at=now,
                due_at=now.date(),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-b",
                tenant_id="tenant-b",
                organization_id="org-tenant-b",
                import_id="import-manual-b",
                row_number=1,
                expected_reference="ORDER-B",
                expected_reference_normalized="ORDER-B",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000001",
                expected_at=now,
                due_at=now.date(),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-out-of-window",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                import_id="import-manual-a",
                row_number=3,
                expected_reference="ORDER-TOO-FAR",
                expected_reference_normalized="ORDER-TOO-FAR",
                expected_amount=Decimal("125.00"),
                currency="KES",
                payer_phone="254700000003",
                expected_at=now + timedelta(days=2),
                due_at=(now + timedelta(days=2)).date(),
            ),
            ExpectedLedgerEntry(
                id="ledger-manual-c",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                import_id="import-manual-a",
                row_number=4,
                expected_reference="ORDER-C",
                expected_reference_normalized="ORDER-C",
                expected_amount=Decimal("75.00"),
                currency="KES",
                payer_phone="254700000004",
                expected_at=now,
                due_at=now.date(),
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
    assert organization_queue.status_code == 200
    assert organization_queue.get_json()["total"] == 0
    assert organization_detail.status_code == 404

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


def test_manual_match_proposal_rejects_duplicate_pending_pairs(workflow_client):
    client, app_module, headers = workflow_client
    from models import ExpectedLedgerEntry, ImportJob, Transaction

    now = datetime.now(UTC)
    with app_module.SessionLocal() as session:
        session.add(ImportJob(
            id="import-manual-duplicate",
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            source="expected_ledger",
            filename="ledger.csv",
            file_format="csv",
            object_key="tenant-a/import-manual-duplicate.csv",
            status="completed",
        ))
        session.add(Transaction(
            id="txn-manual-duplicate",
            trans_id="MPESA-MANUAL-DUPLICATE",
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            provider_account_id="600000",
            trans_amount=Decimal("125.00"),
            currency="KES",
            msisdn="254700000000",
            business_short_code="600000",
            trans_time="20261125120000",
            raw_payload={},
            created_at=now,
        ))
        session.add(ExpectedLedgerEntry(
            id="ledger-manual-duplicate",
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            import_id="import-manual-duplicate",
            row_number=1,
            expected_reference="ORDER-DUPLICATE",
            expected_reference_normalized="ORDER-DUPLICATE",
            expected_amount=Decimal("125.00"),
            currency="KES",
            payer_phone="254700000000",
            expected_at=now,
            due_at=now.date(),
        ))
        session.commit()

    body = {
        "title": "Review manual match",
        "description": "Review the transaction against its ledger entry.",
        "payload": {
            "transaction_id": "txn-manual-duplicate",
            "expected_ledger_entry_id": "ledger-manual-duplicate",
            "reason": "The transaction and ledger evidence share the same reference.",
        },
    }
    created = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-duplicate-first"},
        json=body,
    )
    duplicate = client.post(
        "/api/v1/manual-match-proposals",
        headers={**headers, "Idempotency-Key": "manual-match-duplicate-second"},
        json=body,
    )
    assert created.status_code == 201
    assert duplicate.status_code == 409
    assert duplicate.get_json()["error"] == "proposal_already_pending"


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
    admin_session_id = "support-platform-admin-session"
    from models import UserSession

    with app_module.SessionLocal() as session:
        session.add(UserSession(
            id=admin_session_id,
            user_id="support-platform-admin",
            tenant_id="platform",
            state="ACTIVE",
            active=True,
            mfa_verified=True,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            absolute_expires_at=datetime.now(UTC) + timedelta(hours=1),
        ))
        session.commit()
    admin_token = AuthRBAC.generate_token(
        user_id="support-platform-admin",
        username="support-platform-admin",
        tenant_id="platform",
        roles=["platform-admin"],
        session_id=admin_session_id,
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
    forbidden_fields = (
        "execute",
        "execute_payment",
        "provider_command",
        "destination_account",
        "settlement_instruction",
        "transfer",
        "transfer_money",
        "b2c",
        "b2b",
        "refund",
        "reverse",
        "settle",
        "disburse",
        "approve_disbursement",
    )
    for forbidden_field in forbidden_fields:
        rejected = client.post(
            "/api/v1/refund-reversal-requests",
            headers=headers,
            json={
                "title": "Refund request",
                "payload": {"amount": 100, "currency": "KES", forbidden_field: True},
            },
        )
        assert rejected.status_code == 400
        assert "financial execution fields" in rejected.get_json()["message"]

    created = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={"title": "Refund review request", "payload": {"amount": 100, "currency": "KES", "transaction_id": "txn_test"}},
    )
    assert created.status_code == 201
    assert created.get_json()["item"]["status"] == "requested"
    record_id = created.get_json()["item"]["id"]

    exact_amount = client.post(
        "/api/v1/refund-reversal-requests",
        headers=headers,
        json={
            "title": "Exact amount refund request",
            "payload": {"amount": "125.40", "currency": "KES", "transaction_id": "txn_exact"},
        },
    )
    assert exact_amount.status_code == 201
    assert exact_amount.get_json()["item"]["payload"]["amount"] == "125.40"

    pending_review = client.patch(
        f"/api/v1/refund-reversal-requests/{record_id}",
        headers=headers,
        json={"version": created.get_json()["item"]["version"], "status": "pending_review"},
    )
    assert pending_review.status_code == 200
    reviewed_item = pending_review.get_json()["item"]
    assert reviewed_item["status"] == "pending_review"
    assert reviewed_item["version"] == created.get_json()["item"]["version"] + 1

    listed = client.get(
        "/api/v1/refund-reversal-requests?status=pending_review&q=Refund&page=1&per_page=20",
        headers=headers,
    )
    assert listed.status_code == 200
    assert any(item["id"] == record_id for item in listed.get_json()["items"])

    detailed = client.get(
        f"/api/v1/refund-reversal-requests/{record_id}",
        headers=headers,
    )
    assert detailed.status_code == 200
    assert detailed.get_json()["item"]["version"] == reviewed_item["version"]

    for invalid_amount in ("1e2", "12.3456789", "0", "1."):
        invalid = client.post(
            "/api/v1/refund-reversal-requests",
            headers=headers,
            json={
                "title": "Invalid amount request",
                "payload": {"amount": invalid_amount, "currency": "KES"},
            },
        )
        assert invalid.status_code == 400

    approved_as_financial_action = client.patch(
        f"/api/v1/refund-reversal-requests/{record_id}",
        headers=headers,
        json={"version": reviewed_item["version"], "status": "approved"},
    )
    assert approved_as_financial_action.status_code == 409
    assert approved_as_financial_action.get_json()["error"] == "financial_action_approval_not_supported"


def test_schedule_validation_and_report_summary_execution(workflow_client):
    from report_exports import process_queued_report_runs

    client, app_module, headers = workflow_client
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
    assert scheduled.status_code == 400
    assert scheduled.get_json()["error"] == "validation_error"

    report = client.post(
        "/api/v1/report-runs",
        headers=headers,
        json={"title": "Reconciliation summary", "payload": {"report_type": "reconciliation_summary"}},
    )
    assert report.status_code == 201
    item = report.get_json()["item"]
    assert item["status"] == "queued"
    assert process_queued_report_runs(app_module.SessionLocal)["completed"] == 1
    item = client.get(f"/api/v1/report-runs/{item['id']}", headers=headers).get_json()["item"]
    assert item["status"] == "completed"
    assert item["payload"]["result"]["report_type"] == "reconciliation_summary"
    assert item["payload"]["execution_mode"] == "queued_csv"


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
        json={"title": "Review suspicious transaction", "payload": {"evidence": []}},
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


def test_matching_rule_summary_is_unfiltered_and_updates_are_sorted(workflow_client):
    client, _, headers = workflow_client
    first = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={"title": "First rule", "payload": {"amount_tolerance": 0.5}},
    ).get_json()["item"]
    second = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={"title": "Second rule", "payload": {"amount_tolerance": 1}},
    ).get_json()["item"]

    updated = client.patch(
        f"/api/v1/matching-rules/{first['id']}",
        headers=headers,
        json={"version": first["version"], "description": "Updated after creation."},
    )
    assert updated.status_code == 200

    listed = client.get(
        "/api/v1/matching-rules?status=draft&sort_by=updated_at&sort_order=desc",
        headers=headers,
    )
    assert listed.status_code == 200
    body = listed.get_json()
    assert body["total"] == 2
    assert body["summary"] == {"total": 2, "active": 0, "inactive": 0, "draft": 2}
    assert body["items"][0]["id"] == first["id"]
    assert body["items"][1]["id"] == second["id"]


def test_matching_rule_activation_rejects_engine_scope_conflicts(workflow_client):
    client, _, headers = workflow_client
    first = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={
            "title": "KES account rule",
            "payload": {"currency": "KES", "provider_account_id": "mpesa-account-1"},
        },
    ).get_json()["item"]
    second = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={
            "title": "Another KES account rule",
            "payload": {"currency": "KES", "provider_account_id": "mpesa-account-1"},
        },
    ).get_json()["item"]

    activated = client.patch(
        f"/api/v1/matching-rules/{first['id']}",
        headers=headers,
        json={"version": first["version"], "status": "open"},
    )
    assert activated.status_code == 200

    conflict = client.patch(
        f"/api/v1/matching-rules/{second['id']}",
        headers=headers,
        json={"version": second["version"], "status": "open"},
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["error"] == "matching_rule_conflict"
    assert conflict.get_json()["conflicts"] == [{"id": first["id"], "title": first["title"]}]


def test_matching_rule_versions_preserve_configurations_and_enforce_tenant_scope(workflow_client):
    client, _, headers = workflow_client
    created = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={"title": "Versioned rule", "payload": {"amount_tolerance": 0.5}},
    )
    item = created.get_json()["item"]
    activated = client.patch(
        f"/api/v1/matching-rules/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "open"},
    ).get_json()["item"]
    changed = client.patch(
        f"/api/v1/matching-rules/{item['id']}",
        headers=headers,
        json={
            "version": activated["version"],
            "payload": {"amount_tolerance": 1.25, "time_window_minutes": 10},
        },
    )
    assert changed.status_code == 200

    versions = client.get(
        f"/api/v1/matching-rules/{item['id']}/versions",
        headers=headers,
    )
    assert versions.status_code == 200
    body = versions.get_json()
    assert body["history_complete"] is True
    assert [version["version"] for version in body["items"]] == [1, 2, 3]
    assert body["items"][0]["configuration"]["payload"] == {"amount_tolerance": 0.5}
    assert body["items"][2]["configuration"]["payload"] == {
        "amount_tolerance": 1.25,
        "time_window_minutes": 10,
    }

    other_tenant_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-b",
            username="workflow-admin-b",
            tenant_id="tenant-b",
            roles=["owner"],
        ),
    }
    not_found = client.get(
        f"/api/v1/matching-rules/{item['id']}/versions",
        headers=other_tenant_headers,
    )
    assert not_found.status_code in {403, 404}


def test_risk_rule_filters_versions_and_tenant_scope(workflow_client):
    client, app_module, _headers = workflow_client
    with app_module.SessionLocal() as session:
        for organization_id, slug, owner_id in (
            ("risk-org-a", "risk-org-a", "workflow-admin"),
            ("risk-org-b", "risk-org-b", "workflow-admin-c"),
        ):
            session.add(app_module.Organization(
                id=organization_id,
                tenant_id="tenant-a",
                name=slug,
                slug=slug,
                status="active",
                owner_user_id=owner_id,
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
            ))
            session.add(app_module.OrganizationMembership(
                id=f"membership-{organization_id}",
                tenant_id="tenant-a",
                organization_id=organization_id,
                user_id=owner_id,
                role="owner",
                active=True,
            ))
        session.query(app_module.UserAccount).filter_by(id="workflow-admin", tenant_id="tenant-a").update({
            "attributes": {"email_verified": True, "onboarding_completed": True, "organization_id": "risk-org-a"},
        })
        session.add(app_module.UserAccount(
            id="workflow-admin-c",
            tenant_id="tenant-a",
            username="workflow-admin-c",
            roles=["owner"],
            permissions=[],
            status="active",
            authorization_version=1,
            attributes={"email_verified": True, "onboarding_completed": True, "organization_id": "risk-org-b"},
        ))
        session.commit()
    headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin",
            username="workflow-admin",
            tenant_id="tenant-a",
            roles=["owner"],
            organization_id="risk-org-a",
        ),
    }
    unscoped = client.get("/api/v1/risk-rules", headers=_headers)
    assert unscoped.status_code == 403
    created = client.post(
        "/api/v1/risk-rules",
        headers=headers,
        json={
            "title": "Large M-Pesa transaction",
            "description": "Flag a configured high transaction amount for review.",
            "payload": {
                "rule_code": "amount_threshold",
                "risk_category": "amount",
                "severity": "HIGH",
                "priority": 70,
                "currency": "KES",
                "amount_threshold": "125000.00",
                "notifications_enabled": False,
            },
        },
    )
    assert created.status_code == 201, created.get_json()
    item = created.get_json()["item"]
    updated = client.patch(
        f"/api/v1/risk-rules/{item['id']}",
        headers=headers,
        json={"version": item["version"], "status": "open"},
    )
    assert updated.status_code == 200
    active = updated.get_json()["item"]

    filtered = client.get(
        "/api/v1/risk-rules?category=amount&severity=HIGH&sort_by=priority&sort_order=desc",
        headers=headers,
    )
    assert filtered.status_code == 200
    assert filtered.get_json()["total"] == 1
    assert filtered.get_json()["items"][0]["id"] == active["id"]
    assert "requires_attention" not in filtered.get_json()["summary"]

    versions = client.get(f"/api/v1/risk-rules/{item['id']}/versions", headers=headers)
    assert versions.status_code == 200
    history = versions.get_json()
    assert history["history_complete"] is True
    assert [version["version"] for version in history["items"]] == [1, 2]
    assert history["items"][0]["configuration"]["payload"]["amount_threshold"] == "125000.00"

    other_org_headers = {
        "Authorization": "Bearer " + AuthRBAC.generate_token(
            user_id="workflow-admin-c",
            username="workflow-admin-c",
            tenant_id="tenant-a",
            roles=["owner"],
            organization_id="risk-org-b",
        ),
    }
    hidden = client.get(f"/api/v1/risk-rules/{item['id']}/versions", headers=other_org_headers)
    assert hidden.status_code in {403, 404}
    hidden_executions = client.get(f"/api/v1/risk-rules/{item['id']}/executions", headers=other_org_headers)
    assert hidden_executions.status_code in {403, 404}

    now = datetime.now(UTC)
    with app_module.SessionLocal() as session:
        session.add(app_module.Transaction(
            id="simulation-txn-1", trans_id="SIMULATION-REF-1", tenant_id="tenant-a",
            organization_id="risk-org-a", provider_account_id="source-a", provider="mpesa",
            idempotency_key="simulation-idem-1", provider_transaction_id="SIMULATION-REF-1",
            trans_amount=Decimal("150000.00"), currency="KES", msisdn="254700000001",
            business_short_code="600001", trans_time=now.strftime("%Y%m%d%H%M%S"),
            raw_payload={"source": "test"}, created_at=now,
        ))
        session.commit()
    start_at = (now - timedelta(minutes=1)).isoformat()
    end_at = (now + timedelta(minutes=1)).isoformat()
    simulation_headers = {**headers, "Idempotency-Key": "risk-simulation-test-0001"}
    simulated = client.post(
        f"/api/v1/risk-rules/{active['id']}/simulate",
        headers=simulation_headers,
        json={"start_at": start_at, "end_at": end_at},
    )
    assert simulated.status_code == 201, simulated.get_json()
    run = simulated.get_json()["run"]
    assert run["status"] == "completed"
    assert run["evaluated_count"] == 1
    assert run["matched_count"] == 1
    assert simulated.get_json()["production_alerts_created"] == 0
    assert simulated.get_json()["source_transactions_modified"] == 0
    duplicate = client.post(
        f"/api/v1/risk-rules/{active['id']}/simulate",
        headers=simulation_headers,
        json={"start_at": start_at, "end_at": end_at},
    )
    assert duplicate.status_code == 200
    assert duplicate.get_json()["duplicate_request"] is True
    conflict = client.post(
        f"/api/v1/risk-rules/{active['id']}/simulate",
        headers=simulation_headers,
        json={"start_at": (now - timedelta(minutes=2)).isoformat(), "end_at": end_at},
    )
    assert conflict.status_code == 409
    history_response = client.get(f"/api/v1/risk-rules/{active['id']}/executions", headers=headers)
    assert history_response.status_code == 200
    assert history_response.get_json()["summary"]["matched"] == 1
    with app_module.SessionLocal() as session:
        saved_transaction = session.query(app_module.Transaction).filter_by(id="simulation-txn-1").one()
        assert saved_transaction.trans_amount == Decimal("150000.00")
        assert session.query(app_module.FraudRiskAssessment).filter_by(tenant_id="tenant-a").count() == 0


def test_matching_rule_rejects_unsupported_configuration_fields(workflow_client):
    client, _, headers = workflow_client
    response = client.post(
        "/api/v1/matching-rules",
        headers=headers,
        json={
            "title": "Unsupported operator rule",
            "payload": {"operator": "case_insensitive"},
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "validation_error"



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


def test_investigations_require_organization_and_have_an_authenticated_owner(workflow_client):
    client, app_module, headers = workflow_client
    with app_module.SessionLocal() as session:
        session.add(app_module.Organization(
            id="second-workflow-organization",
            tenant_id="tenant-a",
            name="Second workflow organization",
            slug="second-workflow-organization",
            owner_user_id="workflow-admin",
            status="active",
            settings={"activation": {"status": "ACTIVE"}},
        ))
        session.add(app_module.OrganizationMembership(
            id="workflow-admin-second-organization",
            tenant_id="tenant-a",
            organization_id="second-workflow-organization",
            user_id="workflow-admin",
            role="owner",
            active=True,
        ))
        session.commit()
    unscoped = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={"title": "Unscoped investigation", "payload": {}},
    )
    assert unscoped.status_code == 403
    assert unscoped.get_json()["error"] == "organization_scope_required"

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    scoped_headers = {"Authorization": f"Bearer {scoped_token}"}
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=scoped_headers,
        json={
            "title": "Review elevated risk signal",
            "payload": {},
        },
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["organization_id"] == "org-tenant-a"
    assert item["owner_user_id"] == "workflow-admin"
    assert item["payload"]["assigned_investigator_user_id"] == "workflow-admin"
    assert "automated_risk_assessment" not in item["payload"]
    assert "risk_score" not in item["payload"]


def test_investigation_directory_only_returns_active_verified_organization_members(workflow_client):
    client, app_module, _headers = workflow_client
    with app_module.SessionLocal() as session:
        session.add(app_module.Organization(
            id="org-tenant-a-secondary",
            tenant_id="tenant-a",
            name="Secondary organization",
            slug="secondary-organization",
            owner_user_id="workflow-admin",
            status="active",
            settings={"activation": {"status": "ACTIVE"}},
        ))
        session.add_all([
            app_module.UserAccount(
                id="investigator-active",
                tenant_id="tenant-a",
                username="Active Investigator",
                email="active-investigator@example.test",
                roles=["analyst"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            app_module.UserAccount(
                id="investigator-unverified",
                tenant_id="tenant-a",
                username="Unverified Investigator",
                email="unverified-investigator@example.test",
                roles=["analyst"],
                permissions=[],
                attributes={"email_verified": False},
                status="active",
            ),
            app_module.UserAccount(
                id="investigator-secondary-org",
                tenant_id="tenant-a",
                username="Other Organization Investigator",
                email="secondary-investigator@example.test",
                roles=["analyst"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
        ])
        session.add_all([
            app_module.OrganizationMembership(
                id="membership-investigator-active",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                user_id="investigator-active",
                role="analyst",
                active=True,
            ),
            app_module.OrganizationMembership(
                id="membership-investigator-unverified",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                user_id="investigator-unverified",
                role="analyst",
                active=True,
            ),
            app_module.OrganizationMembership(
                id="membership-investigator-secondary-org",
                tenant_id="tenant-a",
                organization_id="org-tenant-a-secondary",
                user_id="investigator-secondary-org",
                role="analyst",
                active=True,
            ),
        ])
        session.commit()

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    response = client.get(
        "/api/v1/fraud-investigations/investigators",
        headers={"Authorization": f"Bearer {scoped_token}"},
    )

    assert response.status_code == 200, response.get_json()
    investigator_ids = {item["id"] for item in response.get_json()["items"]}
    assert "investigator-active" in investigator_ids
    assert "investigator-unverified" not in investigator_ids
    assert "investigator-secondary-org" not in investigator_ids


def test_investigation_list_summary_and_context_use_scoped_persisted_risk_data(workflow_client):
    client, app_module, headers = workflow_client
    from models import Discrepancy, ReconciliationMatch, Transaction
    from pesaguard.modules.risk.models import FraudRiskAssessment

    transaction = Transaction(
        id="txn-investigation-context",
        trans_id="MPESA-INVESTIGATION-001",
        tenant_id="tenant-a",
        organization_id="org-tenant-a",
        provider_account_id="mpesa-account-a",
        provider="mpesa",
        trans_amount=Decimal("725.50"),
        currency="KES",
        msisdn="254700000000",
        business_short_code="123456",
        trans_time="20261125101500",
        raw_payload={},
    )
    with app_module.SessionLocal() as session:
        session.add(transaction)
        session.add(FraudRiskAssessment(
            id="fraud-investigation-context",
            tenant_id="tenant-a",
            transaction_id=transaction.id,
            risk_score=Decimal("0.9100"),
            risk_level="HIGH",
            action="review",
            reason_codes=["velocity"],
            model_version="fraud-rules-v2",
            rules_triggered=["velocity"],
            features={},
        ))
        session.add(Discrepancy(
            id="MPESA-INVESTIGATION-001-duplicate",
            trans_id=transaction.trans_id,
            tenant_id="tenant-a",
            source_type="transaction",
            source_transaction_id=transaction.id,
            anomaly_type="duplicate_transaction",
            status="needs_review",
            severity="warning",
        ))
        session.add(ReconciliationMatch(
            id="match-investigation-context",
            tenant_id="tenant-a",
            reconciliation_run_id=None,
            transaction_id=transaction.trans_id,
            matched_record=None,
            matching_rules=[],
            match_score=Decimal("0"),
            match_timestamp=datetime.now(UTC),
            engine_version="test-reconciliation-v1",
            status="EXCEPTION",
            processing_latency_ms=Decimal("0"),
        ))
        session.commit()

    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={
            "title": "Review velocity assessment",
            "description": "Review the persisted risk assessment and transaction.",
            "payload": {
                "transaction_id": transaction.id,
                "risk_assessment_id": "fraud-investigation-context",
            },
        },
    )
    assert created.status_code == 201, created.get_json()
    investigation_id = created.get_json()["item"]["id"]

    listed = client.get(
        "/api/v1/fraud-investigations?q=MPESA-INVESTIGATION-001&severity=HIGH&category=velocity",
        headers=headers,
    )
    assert listed.status_code == 200, listed.get_json()
    assert listed.get_json()["total"] == 1
    listed_case = listed.get_json()["items"][0]
    assert listed_case["id"] == investigation_id
    assert listed_case["related_transaction"]["receipt_number"] == transaction.trans_id
    assert listed_case["related_transaction"]["amount"] == "725.50"
    assert listed_case["risk_assessment"]["risk_score"] == "0.9100"
    assert listed_case["risk_assessment"]["rule_explanations"][0]["explanation"] == (
        "Transaction velocity exceeded the configured limit."
    )

    summary = client.get("/api/v1/fraud-investigations/summary", headers=headers)
    assert summary.status_code == 200, summary.get_json()
    summary_body = summary.get_json()
    assert summary_body["total"] == 1
    assert summary_body["by_status"]["open"] == 1
    assert summary_body["by_severity"]["HIGH"] == 1
    assert summary_body["by_category"]["velocity"] == 1
    assert summary_body["high_priority"] == 1

    context = client.get(
        f"/api/v1/fraud-investigations/{investigation_id}/context",
        headers=headers,
    )
    assert context.status_code == 200, context.get_json()
    context_body = context.get_json()
    assert context_body["transaction"]["id"] == transaction.id
    assert context_body["transaction"]["reconciliation_status"] == "EXCEPTION"
    assert "msisdn" not in context_body["transaction"]
    assert context_body["risk_assessment"]["rules_triggered"] == ["velocity"]
    assert "velocity 0.30" in context_body["risk_assessment"]["score_basis"]
    assert context_body["related_exceptions"][0]["id"] == "MPESA-INVESTIGATION-001-duplicate"

    with app_module.SessionLocal() as session:
        assessment = session.query(FraudRiskAssessment).filter_by(
            id="fraud-investigation-context",
        ).one()
        assessment.model_version = "fraud-rules-v1"
        session.commit()
    legacy_context = client.get(
        f"/api/v1/fraud-investigations/{investigation_id}/context",
        headers=headers,
    )
    legacy_assessment = legacy_context.get_json()["risk_assessment"]
    assert legacy_assessment["score_basis"] is None
    assert legacy_assessment["rule_explanations"][0]["explanation"] is None

    timeline = client.get(
        f"/api/v1/fraud-investigations/{investigation_id}/timeline",
        headers=headers,
    )
    assert timeline.status_code == 200, timeline.get_json()
    assert timeline.get_json()["total"] >= 1
    assert timeline.get_json()["items"][0]["actor"] == "workflow-admin"


def test_investigation_creation_resolves_legacy_assessment_receipt_to_scoped_transaction(workflow_client):
    client, app_module, headers = workflow_client
    from models import Transaction
    from pesaguard.modules.risk.models import FraudRiskAssessment

    transaction = Transaction(
        id="txn-risk-alert-receipt-link",
        trans_id="MPESA-RISK-ALERT-RECEIPT-001",
        tenant_id="tenant-a",
        organization_id="org-tenant-a",
        provider_account_id="mpesa-account-a",
        provider="mpesa",
        trans_amount=Decimal("480.00"),
        currency="KES",
        msisdn="254700000000",
        business_short_code="123456",
        trans_time="20261125101500",
        raw_payload={},
    )
    with app_module.SessionLocal() as session:
        session.add(transaction)
        session.add(FraudRiskAssessment(
            id="fraud-assessment-legacy-receipt",
            tenant_id="tenant-a",
            transaction_id=transaction.trans_id,
            risk_score=Decimal("0.8200"),
            risk_level="HIGH",
            action="review",
            reason_codes=["velocity"],
            model_version="fraud-rules-v2",
            rules_triggered=["velocity"],
            features={},
        ))
        session.commit()

    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={
            "title": "Review legacy receipt risk signal",
            "description": "Review the persisted signal with the associated transaction.",
            "payload": {"risk_assessment_id": "fraud-assessment-legacy-receipt"},
        },
    )
    assert created.status_code == 201, created.get_json()
    investigation = created.get_json()["item"]
    assert investigation["payload"]["transaction_id"] == transaction.id
    assert investigation["payload"]["risk_assessment_id"] == "fraud-assessment-legacy-receipt"

    listed = client.get(
        "/api/v1/fraud-investigations?q=fraud-assessment-legacy-receipt",
        headers=headers,
    )
    assert listed.status_code == 200, listed.get_json()
    assert listed.get_json()["total"] == 1
    assert listed.get_json()["items"][0]["risk_assessment"]["id"] == "fraud-assessment-legacy-receipt"

    context = client.get(
        f"/api/v1/fraud-investigations/{investigation['id']}/context",
        headers=headers,
    )
    assert context.status_code == 200, context.get_json()
    assert context.get_json()["transaction"]["id"] == transaction.id
    assert context.get_json()["risk_assessment"]["id"] == "fraud-assessment-legacy-receipt"


def test_investigation_creation_rejects_client_supplied_risk_scores(workflow_client):
    client, _app_module, headers = workflow_client
    response = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={
            "title": "Untrusted score must not become evidence",
            "payload": {"risk_score": "0.99", "risk_level": "CRITICAL"},
        },
    )
    assert response.status_code == 400
    assert "persisted risk assessment" in response.get_json()["message"]


def test_investigation_evidence_is_audited_and_cannot_be_replaced(workflow_client):
    client, app_module, _ = workflow_client
    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    headers = {"Authorization": f"Bearer {scoped_token}"}
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=headers,
        json={"title": "Evidence access audit", "payload": {}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    record_id = item["id"]

    added = client.post(
        f"/api/v1/fraud-investigations/{record_id}/evidence",
        headers=headers,
        json={
            "evidence": {
                "type": "transaction_reference",
                "reference": "TX-EVIDENCE-1",
            },
        },
    )
    assert added.status_code == 201

    listed = client.get("/api/v1/fraud-investigations", headers=headers)
    listed_item = next(row for row in listed.get_json()["items"] if row["id"] == record_id)
    assert "evidence" not in listed_item["payload"]

    evidence_view = client.get(
        f"/api/v1/fraud-investigations/{record_id}/evidence",
        headers=headers,
    )
    assert evidence_view.status_code == 200
    assert evidence_view.get_json()["items"][0]["reference"] == "TX-EVIDENCE-1"

    evidence_export = client.get(
        f"/api/v1/fraud-investigations/{record_id}/evidence/export",
        headers=headers,
    )
    assert evidence_export.status_code == 200
    assert evidence_export.headers["Cache-Control"] == "private, no-store"
    assert evidence_export.get_json()["items"][0]["reference"] == "TX-EVIDENCE-1"

    replacement = client.patch(
        f"/api/v1/fraud-investigations/{record_id}",
        headers=headers,
        json={
            "version": added.get_json()["item"]["version"],
            "payload": {"evidence": []},
        },
    )
    assert replacement.status_code == 409
    assert replacement.get_json()["error"] == "investigation_evidence_immutable"

    from action_audit import ActionAuditEntry

    with app_module.SessionLocal() as session:
        operations = {
            entry.details["operation"]
            for entry in session.query(ActionAuditEntry).filter_by(
                tenant_id="tenant-a",
                resource_id=record_id,
            ).all()
        }
    assert {
        "evidence_added",
        "evidence_viewed",
        "evidence_exported",
    }.issubset(operations)


def test_investigation_closure_requires_organization_owner_and_reason(workflow_client):
    client, app_module, _ = workflow_client
    seed_account(
        app_module.SessionLocal,
        user_id="investigation-analyst",
        tenant_id="tenant-a",
        roles=["analyst"],
    )
    owner_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    analyst_token = AuthRBAC.generate_token(
        user_id="investigation-analyst",
        username="investigation-analyst",
        tenant_id="tenant-a",
        roles=["analyst"],
        organization_id="org-tenant-a",
    )
    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    created = client.post(
        "/api/v1/fraud-investigations",
        headers=owner_headers,
        json={"title": "Closure authorization", "payload": {}},
    )
    assert created.status_code == 201
    item = created.get_json()["item"]

    unauthorized = client.patch(
        f"/api/v1/fraud-investigations/{item['id']}",
        headers=analyst_headers,
        json={
            "version": item["version"],
            "status": "closed",
            "transition_reason": "Close after review",
        },
    )
    assert unauthorized.status_code == 403
    assert unauthorized.get_json()["error"] in {
        "insufficient_scope",
        "investigation_closure_forbidden",
    }

    missing_reason = client.patch(
        f"/api/v1/fraud-investigations/{item['id']}",
        headers=owner_headers,
        json={"version": item["version"], "status": "closed"},
    )
    assert missing_reason.status_code == 400
    assert missing_reason.get_json()["error"] == "transition_reason_required"

    closed = client.patch(
        f"/api/v1/fraud-investigations/{item['id']}",
        headers=owner_headers,
        json={
            "version": item["version"],
            "status": "closed",
            "transition_reason": "Evidence review is complete and no further action is required.",
        },
    )
    assert closed.status_code == 200
    assert closed.get_json()["item"]["status"] == "closed"


def test_sensitive_findings_are_human_labeled_and_require_independent_review(workflow_client):
    client, app_module, _ = workflow_client
    seed_account(
        app_module.SessionLocal,
        user_id="independent-finding-reviewer",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    creator_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    creator_headers = {"Authorization": f"Bearer {creator_token}"}
    reviewer_token = AuthRBAC.generate_token(
        user_id="independent-finding-reviewer",
        username="independent-finding-reviewer",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
    created = client.post(
        "/api/v1/data-quality-findings",
        headers=creator_headers,
        json={
            "title": "Sensitive financial integrity finding",
            "payload": {
                "finding_code": "SOURCE_REFERENCE_CONFLICT",
                "sensitivity_level": "sensitive",
                "finding_origin": "system_generated",
            },
        },
    )
    assert created.status_code == 201
    item = created.get_json()["item"]
    assert item["payload"]["finding_origin"] == "human_conclusion"
    assert item["payload"]["review_status"] == "pending"

    self_review = client.patch(
        f"/api/v1/data-quality-findings/{item['id']}",
        headers=creator_headers,
        json={
            "version": item["version"],
            "status": "triage",
            "transition_reason": "Review source reference evidence.",
        },
    )
    assert self_review.status_code == 403
    assert self_review.get_json()["error"] == "independent_review_required"

    reviewed = client.patch(
        f"/api/v1/data-quality-findings/{item['id']}",
        headers=reviewer_headers,
        json={
            "version": item["version"],
            "status": "triage",
            "transition_reason": "Independent review confirms the source conflict is actionable.",
        },
    )
    assert reviewed.status_code == 200
    reviewed_payload = reviewed.get_json()["item"]["payload"]
    assert reviewed_payload["review_status"] == "reviewed"
    assert reviewed_payload["reviewed_by"] == "independent-finding-reviewer"



def test_workflow_creation_cannot_bypass_review_or_execution_transitions(workflow_client):
    client, _, headers = workflow_client
    attempts = [
        (
            "/api/v1/settlement-reviews",
            {"title": "Bypass settlement review", "status": "approved", "payload": {"amount": 100, "currency": "KES"}},
            "unsupported_status",
        ),
        (
            "/api/v1/refund-reversal-requests",
            {"title": "Bypass refund review", "status": "approved", "payload": {"amount": 100, "currency": "KES"}},
            "unsupported_status",
        ),
        (
            "/api/v1/privacy-requests",
            {"title": "Bypass privacy review", "status": "completed", "payload": {"request_type": "deletion"}},
            "invalid_initial_status",
        ),
        (
            "/api/v1/report-runs",
            {"title": "Fake completed report", "status": "completed", "payload": {"report_type": "transactions"}},
            "invalid_initial_status",
        ),
        (
            "/api/v1/matching-rules",
            {"title": "Unreviewed active rule", "status": "open", "payload": {"amount_tolerance": 0, "time_window_minutes": 5}},
            "invalid_initial_status",
        ),
    ]
    for endpoint, body, expected_error in attempts:
        response = client.post(endpoint, headers=headers, json=body)
        assert response.status_code == 400
        assert response.get_json()["error"] == expected_error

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
    assert scheduled_reconciliation.status_code == 403
    assert scheduled_reconciliation.get_json()["error"] == "organization_scope_required"


def test_organization_scoped_schedule_update_reaches_configuration_validation(workflow_client):
    from workflow_models import TenantWorkflowRecord

    client, app_module, _headers = workflow_client
    with app_module.SessionLocal() as session:
        session.add(TenantWorkflowRecord(
            id="scoped-schedule-update",
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            domain="scheduled_reconciliation",
            status="disabled",
            title="Schedule awaiting configuration",
            payload={
                "cadence": "daily",
                "enabled": False,
                "lookback_days": 7,
                "provider_account_id": "missing-provider",
                "expected_ledger_import_id": "missing-ledger",
                "matching_configuration": {},
            },
            created_by="workflow-admin",
            updated_by="workflow-admin",
        ))
        session.commit()

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    response = client.patch(
        "/api/v1/reconciliation-schedules/scoped-schedule-update",
        headers={"Authorization": f"Bearer {scoped_token}"},
        json={"status": "scheduled", "version": 1},
    )

    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "scheduled_reconciliation_selection_invalid"


def test_schedule_summary_and_execution_history_are_organization_scoped(workflow_client):
    from workflow_models import TenantWorkflowRecord

    client, app_module, _ = workflow_client
    with app_module.SessionLocal() as session:
        session.add(app_module.Organization(
            id="schedule-org-b",
            tenant_id="tenant-a",
            name="schedule-org-b",
            slug="schedule-org-b",
            owner_user_id="workflow-admin",
            status="active",
            settings={},
        ))
        session.add_all([
            TenantWorkflowRecord(
                id="schedule-a",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                domain="scheduled_reconciliation",
                status="scheduled",
                title="Organization A schedule",
                payload={"cadence": "daily", "next_run_at": "2026-10-19T06:00:00+00:00"},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
            TenantWorkflowRecord(
                id="schedule-b",
                tenant_id="tenant-a",
                organization_id="schedule-org-b",
                domain="scheduled_reconciliation",
                status="scheduled",
                title="Organization B schedule",
                payload={"cadence": "daily", "next_run_at": "2026-10-19T06:00:00+00:00"},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
            TenantWorkflowRecord(
                id="schedule-run-a",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                domain="reconciliation_run",
                status="completed",
                title="Organization A execution",
                payload={"schedule_id": "schedule-a"},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
            TenantWorkflowRecord(
                id="schedule-run-b",
                tenant_id="tenant-a",
                organization_id="schedule-org-b",
                domain="reconciliation_run",
                status="completed",
                title="Organization B execution",
                payload={"schedule_id": "schedule-b"},
                created_by="workflow-admin",
                updated_by="workflow-admin",
            ),
        ])
        session.commit()

    scoped_token = AuthRBAC.generate_token(
        user_id="workflow-admin",
        username="workflow-admin",
        tenant_id="tenant-a",
        roles=["owner"],
        organization_id="org-tenant-a",
    )
    headers = {"Authorization": f"Bearer {scoped_token}"}

    summary = client.get("/api/v1/reconciliation-schedules/summary", headers=headers)
    assert summary.status_code == 200, summary.get_json()
    assert summary.get_json()["total"] == 1
    assert summary.get_json()["active"] == 1
    assert summary.get_json()["total_executions"] == 1

    history = client.get("/api/v1/reconciliation-schedules/schedule-a/runs", headers=headers)
    assert history.status_code == 200, history.get_json()
    assert history.get_json()["total"] == 1
    assert history.get_json()["items"][0]["id"] == "schedule-run-a"
    assert client.get(
        "/api/v1/reconciliation-schedules/schedule-b/runs",
        headers=headers,
    ).status_code == 404
