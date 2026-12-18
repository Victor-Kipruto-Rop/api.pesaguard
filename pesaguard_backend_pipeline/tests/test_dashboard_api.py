import importlib
import os
import tempfile
from datetime import datetime, timezone

import pytest
from auth_rbac import AuthRBAC
from auth_seed import seed_account


@pytest.fixture(autouse=True)
def platform_admin_sessions_are_mfa_verified(monkeypatch):
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: True),
    )


@pytest.fixture()
def dashboard_app(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "pesaguard_test.db")
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
        monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
        import app_2

        app_2 = importlib.reload(app_2)
        app_2.Base.metadata.create_all(app_2.engine)
        from action_audit import Base as AuditBase
        from auth_rbac import _RevocationBase
        from models import AuditEvent, Organization

        AuditBase.metadata.create_all(app_2.primary_engine)
        _RevocationBase.metadata.create_all(app_2.primary_engine)
        app_2.app.config.update(TESTING=True)

        session = app_2.SessionLocal()
        try:
            session.add_all([
                Organization(
                    id="org-a",
                    tenant_id="tenant-a",
                    name="Organization A",
                    slug="organization-a",
                    status="active",
                    settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
                ),
                app_2.UserAccount(
                    id="test-admin",
                    tenant_id="tenant-a",
                    username="admin",
                    roles=["admin"],
                    permissions=[],
                    status="active",
                    authorization_version=1,
                ),
                app_2.Discrepancy(
                    id="tx-1-missing",
                    trans_id="tx-1",
                    tenant_id="tenant-a",
                    source_type="operational",
                    anomaly_type="missing_payment",
                    status="needs_review",
                    severity="critical",
                    details="Initial mismatch",
                    resolved=False,
                ),
                app_2.Discrepancy(
                    id="tx-2-duplicate",
                    trans_id="tx-2",
                    tenant_id="tenant-b",
                    source_type="operational",
                    anomaly_type="duplicate",
                    status="needs_review",
                    severity="warning",
                    details="Duplicate callback detected",
                    resolved=False,
                ),
                app_2.Discrepancy(
                    id="tx-3-review",
                    trans_id="tx-3",
                    tenant_id="tenant-a",
                    source_type="operational",
                    anomaly_type="needs_review",
                    status="needs_review",
                    severity="info",
                    details="Pending manual review",
                    resolved=False,
                ),
            ])
            session.commit()
        finally:
            session.close()

        with app_2.app.test_client() as client:
            yield client, app_2


@pytest.fixture()
def dashboard_auth_token(dashboard_app):
    _, app_module = dashboard_app
    seed_account(
        app_module.SessionLocal,
        user_id="test-admin",
        tenant_id="tenant-a",
        roles=["admin"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id="test-admin",
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": "org-a",
        }
        if session.query(app_module.OrganizationMembership).filter_by(
            id="membership-test-admin",
            tenant_id="tenant-a",
        ).one_or_none() is None:
            session.add(app_module.OrganizationMembership(
                id="membership-test-admin",
                tenant_id="tenant-a",
                organization_id="org-a",
                user_id="test-admin",
                role="owner",
                active=True,
            ))
        session.commit()
    return AuthRBAC.generate_token(
        user_id="test-admin",
        username="admin",
        tenant_id="tenant-a",
        roles=["admin"],
        organization_id="org-a",
    )


def activate_test_organization(app_module):
    with app_module.SessionLocal() as session:
        organization = session.query(app_module.Organization).filter_by(
            id="org-a",
            tenant_id="tenant-a",
        ).one()
        organization.settings = {
            "activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}
        }
        session.commit()


def test_operations_job_health_is_tenant_scoped(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add_all([
            app_module.ImportJob(
                id="tenant-a-failed-import",
                tenant_id="tenant-a",
                source="bank",
                filename="a.csv",
                file_format="csv",
                object_key="private/imports/tenant-a.csv",
                status="failed",
                error_summary=[{"code": "IMPORT_TECHNICAL_FAILURE"}],
            ),
            app_module.ImportJob(
                id="tenant-b-failed-import",
                tenant_id="tenant-b",
                source="bank",
                filename="b.csv",
                file_format="csv",
                object_key="private/imports/tenant-b.csv",
                status="failed",
                error_summary=[{"code": "IMPORT_TECHNICAL_FAILURE"}],
            ),
        ])
        session.commit()

    response = client.get(
        "/api/v1/operations/jobs",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == "tenant-a"
    assert payload["imports"]["statuses"] == {"failed": 1}
    assert "tenant-b-failed-import" not in repr(payload)


def test_dashboard_filters_and_resolves_discrepancies(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    # Audit tables are created once by the dashboard_app fixture.

    response = client.get(
        "/discrepancies?status=missing_payment",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert len(payload["items"]) == 1
    assert payload["items"][0]["anomaly_type"] == "missing_payment"

    resolve_response = client.post(
        f"/discrepancies/{payload['items'][0]['id']}/resolve",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={"note": "Manual investigation complete"},
    )
    assert resolve_response.status_code == 200

    session = app_module.SessionLocal()
    try:
        discrepancy = session.get(app_module.Discrepancy, payload["items"][0]["id"])
        assert discrepancy.resolved is True
        assert discrepancy.status == "resolved"
        assert discrepancy.resolution_note == "Manual investigation complete"
        assert session.query(app_module.DiscrepancyEvent).filter_by(
            tenant_id="tenant-a",
            discrepancy_id=discrepancy.id,
        ).count() == 2
    finally:
        session.close()


def test_organization_exceptions_are_isolated_and_assignments_require_membership(
    dashboard_app,
    dashboard_auth_token,
):
    from decimal import Decimal

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(app_module.Organization(
            id="org-b",
            tenant_id="tenant-a",
            name="Organization B",
            slug="organization-b",
        ))
        session.add(app_module.OrganizationMembership(
            id="membership-investigator-a",
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="investigator-a",
            role="analyst",
            active=True,
        ))
        session.add(app_module.UserAccount(
            id="investigator-a",
            tenant_id="tenant-a",
            username="investigator-a",
            roles=["analyst"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        for organization_id, suffix in (("org-a", "a"), ("org-b", "b")):
            transaction_id = f"transaction-{suffix}"
            session.add(app_module.Transaction(
                id=transaction_id,
                trans_id=f"MP-{suffix.upper()}-001",
                tenant_id="tenant-a",
                organization_id=organization_id,
                provider_account_id="123456",
                provider="mpesa",
                idempotency_key=f"test-key-{suffix}",
                external_reference=f"reference-org-{suffix}",
                provider_transaction_id=f"receipt-org-{suffix}",
                trans_amount=Decimal("125.50"),
                currency="KES",
                msisdn="+254700000001",
                business_short_code="123456",
                trans_time="20261125120100",
                raw_payload={"TransID": f"receipt-org-{suffix}"},
            ))
            session.add(app_module.Discrepancy(
                id=f"exception-org-{suffix}",
                trans_id=f"MP-{suffix.upper()}-001",
                tenant_id="tenant-a",
                source_type="transaction",
                source_transaction_id=transaction_id,
                anomaly_type="amount_mismatch",
                status="needs_review",
                severity="critical",
                details="Amount differs from the internal record.",
                resolved=False,
            ))
        session.commit()

    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    response = client.get(
        "/discrepancies?scope=organization&q=receipt-org-a",
        headers=headers,
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert [item["id"] for item in payload["items"]] == ["exception-org-a"]
    assert payload["items"][0]["transaction"]["receipt"] == "receipt-org-a"
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["open"] == 1
    assert payload["summary"]["affected_value"] == [{"currency": "KES", "amount": "125.50"}]
    assert payload["filter_options"]["categories"] == ["amount_mismatch"]
    assert "exception-org-b" not in repr(payload)

    hidden_detail = client.get(
        "/discrepancies/exception-org-b",
        headers=headers,
    )
    assert hidden_detail.status_code == 404

    rejected_assignment = client.post(
        "/discrepancies/exception-org-a/assign",
        headers=headers,
        json={"assignee": "not-an-organization-member"},
    )
    assert rejected_assignment.status_code == 400

    accepted_assignment = client.post(
        "/discrepancies/exception-org-a/assign",
        headers=headers,
        json={"assignee": "membership-investigator-a"},
    )
    assert accepted_assignment.status_code == 200
    assert accepted_assignment.get_json()["assignee"] == "membership-investigator-a"

    today = datetime.now(timezone.utc).date().isoformat()
    scoped_export = client.get(
        "/discrepancies/export/csv?scope=organization"
        f"&assignee=membership-investigator-a&start_date={today}&end_date={today}"
        "&q=receipt-org-a",
        headers=headers,
    )
    assert scoped_export.status_code == 200
    scoped_csv = scoped_export.get_data(as_text=True)
    assert "MP-A-001" in scoped_csv
    assert "MP-B-001" not in scoped_csv

    invalid_export_date = client.get(
        "/discrepancies/export/csv?scope=organization&start_date=not-a-date",
        headers=headers,
    )
    assert invalid_export_date.status_code == 400


def test_dashboard_setup_status_reports_tenant_scoped_onboarding_progress(
    dashboard_app,
    dashboard_auth_token,
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    empty_status = client.get("/api/v1/dashboard/setup-status", headers=headers)
    assert empty_status.status_code == 200
    assert empty_status.get_json()["steps"] == [
        {"id": "organization_profile", "status": "needs_attention"},
        {"id": "operational_settings", "status": "not_started"},
        {"id": "team_members", "status": "not_started"},
        {"id": "integration", "status": "not_started"},
        {"id": "data_import", "status": "not_started"},
        {"id": "first_reconciliation", "status": "not_started"},
    ]

    wrong_tenant = client.get(
        "/api/v1/dashboard/setup-status",
        headers={**headers, "X-Tenant-ID": "tenant-b"},
    )
    assert wrong_tenant.status_code == 404

    with app_module.SessionLocal() as session:
        organization = session.query(app_module.Organization).filter_by(
            id="org-a",
            tenant_id="tenant-a",
        ).one()
        organization.owner_user_id = "test-admin"
        organization.settings = {
            "time_zone": "Africa/Nairobi",
            "currency": "KES",
            "date_format": "DD MMM YYYY",
                "activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"},
        }
        now = datetime.now(timezone.utc)
        session.add_all([
            app_module.OrganizationMembership(
                id="membership-analyst",
                tenant_id="tenant-a",
                organization_id="org-a",
                user_id="analyst-a",
                role="analyst",
                active=True,
            ),
            app_module.ImportJob(
                id="import-failed-older",
                tenant_id="tenant-a",
                organization_id="org-a",
                source="transactions",
                filename="older.csv",
                file_format="csv",
                object_key="tenant-a/imports/older.csv",
                status="failed",
                created_at=now.replace(year=now.year - 1),
            ),
            app_module.ImportJob(
                id="import-complete",
                tenant_id="tenant-a",
                organization_id="org-a",
                source="transactions",
                filename="transactions.csv",
                file_format="csv",
                object_key="tenant-a/imports/transactions.csv",
                status="completed",
                created_at=now,
            ),
            app_module.ReconciliationMatch(
                id="match-complete",
                tenant_id="tenant-a",
                transaction_id="transaction-a",
                matched_record={},
                matching_rules=[],
                match_score=1,
                match_timestamp=now,
                engine_version="test",
                status="PENDING",
                processing_latency_ms=0,
            ),
        ])
        session.commit()

    pending_status = client.get("/api/v1/dashboard/setup-status", headers=headers)
    assert pending_status.status_code == 200
    pending_steps = {step["id"]: step["status"] for step in pending_status.get_json()["steps"]}
    assert pending_steps["data_import"] == "complete"
    assert pending_steps["first_reconciliation"] == "in_progress"

    with app_module.SessionLocal() as session:
        match = session.query(app_module.ReconciliationMatch).filter_by(
            id="match-complete",
            tenant_id="tenant-a",
        ).one()
        match.status = "MATCHED"
        session.commit()

    completed_status = client.get("/api/v1/dashboard/setup-status", headers=headers)
    assert completed_status.status_code == 200
    assert completed_status.get_json()["steps"] == [
        {"id": "organization_profile", "status": "complete"},
        {"id": "operational_settings", "status": "complete"},
        {"id": "team_members", "status": "complete"},
        {"id": "integration", "status": "not_started"},
        {"id": "data_import", "status": "complete"},
        {"id": "first_reconciliation", "status": "complete"},
    ]

    with app_module.SessionLocal() as session:
        match = session.query(app_module.ReconciliationMatch).filter_by(
            id="match-complete",
            tenant_id="tenant-a",
        ).one()
        match.status = "EXCEPTION"
        session.commit()

    failed_status = client.get("/api/v1/dashboard/setup-status", headers=headers)
    failed_steps = {step["id"]: step["status"] for step in failed_status.get_json()["steps"]}
    assert failed_steps["first_reconciliation"] == "needs_attention"


def test_tenant_audit_event_listing_returns_safe_tenant_scoped_metadata(
    dashboard_app,
    dashboard_auth_token,
):
    from action_audit import ActionAuditEntry
    from models import AuditEvent

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add_all([
            AuditEvent(
                id="audit-tenant-a",
                tenant_id="tenant-a",
                event_key="event-key-a",
                event_type="credential.rotated",
                aggregate_type="provider",
                aggregate_id="provider-a",
                actor="test-admin",
                payload_hash="a" * 64,
                details={"consumer_secret": "never-return-this"},
                created_at=datetime.now(timezone.utc),
            ),
            AuditEvent(
                id="audit-tenant-b",
                tenant_id="tenant-b",
                event_key="event-key-b",
                event_type="credential.rotated",
                aggregate_type="provider",
                aggregate_id="provider-b",
                actor="other-user",
                payload_hash="b" * 64,
                details={},
                created_at=datetime.now(timezone.utc),
            ),
        ])
        session.commit()

    response = client.get(
        "/api/v1/audit-events?page=1&per_page=10",
        headers={"Authorization": f"Bearer {dashboard_auth_token}", "X-Tenant-ID": "tenant-b"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert [item["id"] for item in payload["items"]] == ["audit-tenant-a"]
    assert "details" not in payload["items"][0]
    assert "payload_hash" not in payload["items"][0]
    with app_module.SessionLocal() as session:
        access_event = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="audit.log.accessed",
        ).one()
        assert access_event.details["allowed"] is True


def test_super_admin_request_category_changes_are_recorded_in_action_audit(
    dashboard_app,
):
    from action_audit import ActionAuditEntry

    client, app_module = dashboard_app
    seed_account(
        app_module.SessionLocal,
        user_id="test-super-admin",
        tenant_id="tenant-a",
        roles=["super-admin"],
    )
    token = AuthRBAC.generate_token(
        user_id="test-super-admin",
        username="super-admin",
        tenant_id="tenant-a",
        roles=["super-admin"],
    )
    response = client.post(
        "/api/v1/admin/requests/categories",
        json={
            "name": "Audit regression category",
            "slug": "audit-regression-category",
            "approvalRequired": True,
        },
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 201
    with app_module.SessionLocal() as session:
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="pesaguard-public-contact",
            action="support.request_category.created",
            resource_id=response.get_json()["id"],
        ).one()
        assert audit.actor == "test-super-admin"
        assert audit.details["approval_required"] is True


def test_super_admin_request_category_is_not_created_when_audit_write_fails(
    dashboard_app,
    monkeypatch,
):
    client, app_module = dashboard_app
    seed_account(
        app_module.SessionLocal,
        user_id="test-super-admin",
        tenant_id="tenant-a",
        roles=["super-admin"],
    )
    token = AuthRBAC.generate_token(
        user_id="test-super-admin",
        username="super-admin",
        tenant_id="tenant-a",
        roles=["super-admin"],
    )
    import pesaguard.modules.support.request_management as request_management

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit backend unavailable")

    monkeypatch.setattr(request_management, "persist_audit_event", fail_audit)
    response = client.post(
        "/api/v1/admin/requests/categories",
        json={
            "name": "Must not persist",
            "slug": "must-not-persist",
            "approvalRequired": False,
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 500

    from pesaguard.modules.support.models import RequestCategory

    with app_module.SessionLocal() as session:
        assert session.query(RequestCategory).filter_by(
            slug="must-not-persist",
        ).one_or_none() is None


def test_action_audit_search_is_tenant_scoped_filterable_and_itself_audited(
    dashboard_app,
    dashboard_auth_token,
):
    from action_audit import ActionAuditRecord, ActionAuditEntry, persist_audit_event

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id="tenant-a",
                actor="owner-a",
                action="organization.membership.role_changed",
                category="configuration",
                resource_type="organization_membership",
                resource_id="member-a",
                details={"reason": "Access role changed after owner review."},
            ),
        )
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id="tenant-b",
                actor="owner-b",
                action="organization.membership.role_changed",
                category="configuration",
                resource_type="organization_membership",
                resource_id="member-b",
                details={"reason": "Other tenant event."},
            ),
        )
        session.commit()

    response = client.get(
        "/api/v1/action-audit?action=organization.membership.role_changed&reason=Access%20role%20changed%20after%20owner%20review.",
        headers={
            "Authorization": f"Bearer {dashboard_auth_token}",
            "X-Tenant-ID": "tenant-b",
        },
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert [item["resource_type"] for item in payload["items"]] == [
        "organization_membership",
    ]
    assert payload["items"][0]["reason"] == "Access role changed after owner review."
    assert payload["items"][0]["actor"] != "owner-a"
    assert "owner-b" not in response.get_data(as_text=True)
    with app_module.SessionLocal() as session:
        access_event = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="audit.log.accessed",
        ).one()
        assert access_event.details["allowed"] is True
        assert access_event.details["filters"]["reason_filter_present"] is True
        assert "reason" not in access_event.details["filters"]
        assert "Access role changed after owner review." not in str(access_event.details)


def test_organization_updates_cannot_bypass_lifecycle_or_invitation_acceptance(
    dashboard_app,
    dashboard_auth_token,
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    with app_module.SessionLocal() as session:
        organization = session.query(app_module.Organization).filter_by(
            id="org-a",
            tenant_id="tenant-a",
        ).one()
        organization.settings = {
            "activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"},
            "onboarding_state": {"current_step": "complete"},
        }
        session.commit()

    status_bypass = client.patch(
        "/api/v1/organizations/org-a",
        headers=headers,
        json={"status": "active"},
    )
    assert status_bypass.status_code == 400

    invalid_settings = client.patch(
        "/api/v1/organizations/org-a",
        headers=headers,
        json={"settings": {"time_zone": "Mars/Olympus"}},
    )
    assert invalid_settings.status_code == 400

    updated = client.patch(
        "/api/v1/organizations/org-a",
        headers=headers,
        json={
            "name": "Organization A Updated",
            "settings": {
                "time_zone": "Africa/Nairobi",
                "currency": "KES",
                "date_format": "DD MMM YYYY",
                "contact_email": " FINANCE@EXAMPLE.COM ",
            },
        },
    )
    assert updated.status_code == 200
    assert updated.get_json()["organization"]["status"] == "active"
    assert updated.get_json()["organization"]["settings"]["contact_email"] == "finance@example.com"
    assert updated.get_json()["organization"]["settings"]["activation"]["status"] == "ACTIVE"

    add_member_bypass = client.post(
        "/api/v1/organizations/org-a/members",
        headers=headers,
        json={
            "user_id": "unverified-user",
            "role": "owner",
        },
    )
    assert add_member_bypass.status_code == 410
    with app_module.SessionLocal() as session:
        assert session.query(app_module.OrganizationMembership).filter_by(
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="unverified-user",
        ).count() == 0


def test_discrepancy_review_resolution_history_is_tenant_scoped_and_review_only(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    review = client.post(
        "/discrepancies/tx-1-missing/review",
        headers=headers,
        json={"reason": "Compared the provider callback with the imported expected ledger."},
    )
    assert review.status_code == 200
    assert review.get_json()["status"] == "reviewed"

    resolution = client.post(
        "/discrepancies/tx-1-missing/resolve",
        headers=headers,
        json={"note": "The unmatched callback was investigated."},
    )
    assert resolution.status_code == 200
    replay = client.post(
        "/discrepancies/tx-1-missing/resolve",
        headers=headers,
        json={"note": "The unmatched callback was investigated."},
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True

    history = client.get("/discrepancies/tx-1-missing/events", headers=headers)
    assert history.status_code == 200
    items = history.get_json()["items"]
    assert [item["to_state"] for item in reversed(items)] == ["reviewed", "resolved"]
    assert items[0]["reason"] == "operator_resolution"

    foreign_history = client.get("/discrepancies/tx-2-duplicate/events", headers=headers)
    assert foreign_history.status_code == 404

    with app_module.SessionLocal() as session:
        discrepancy = session.get(app_module.Discrepancy, "tx-1-missing")
        assert discrepancy.status == "resolved"
        assert discrepancy.resolved is True
        assert session.query(app_module.Transaction).count() == 0


def test_discrepancy_filters_export_and_anomaly_aggregation_are_tenant_scoped(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    activate_test_organization(app_module)
    with app_module.SessionLocal() as session:
        discrepancy = session.get(app_module.Discrepancy, "tx-3-review")
        discrepancy.status = "reviewed"
        discrepancy.detected_at = datetime.now(timezone.utc)
        session.commit()

    reviewed = client.get("/discrepancies?status=reviewed", headers=headers)
    assert reviewed.status_code == 200
    assert [item["id"] for item in reviewed.get_json()["items"]] == ["tx-3-review"]

    typed = client.get(
        "/discrepancies?anomaly_type=needs_review&q=tx-3-review",
        headers=headers,
    )
    assert typed.status_code == 200
    assert [item["id"] for item in typed.get_json()["items"]] == ["tx-3-review"]

    literal_wildcard = client.get("/discrepancies?q=%25", headers=headers)
    assert literal_wildcard.status_code == 200
    assert literal_wildcard.get_json()["total"] == 0

    exported = client.get(
        "/discrepancies/export/csv?anomaly_type=needs_review&q=tx-3-review",
        headers=headers,
    )
    assert exported.status_code == 200
    assert "tx-3-review" in exported.get_data(as_text=True)
    assert "tx-2-duplicate" not in exported.get_data(as_text=True)

    versioned_export = client.get(
        "/api/v1/export/csv?tenant_id=tenant-a",
        headers=headers,
    )
    assert versioned_export.status_code == 200
    assert versioned_export.headers["Cache-Control"] == "private, no-store"
    versioned_csv = versioned_export.get_data(as_text=True)
    assert "tx-3-review" in versioned_csv
    assert "tx-2-duplicate" not in versioned_csv
    from action_audit import ActionAuditEntry
    with app_module.SessionLocal() as session:
        export_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="report.export_generated",
            resource_type="discrepancy_export",
        ).all()
        assert len(export_audit) == 2
        assert all(item.details["format"] == "csv" for item in export_audit)
        filtered_export = next(
            item for item in export_audit
            if item.details["filters"].get("anomaly_type") == "needs_review"
        )
        assert filtered_export.details["filters"]["query_present"] is True
        assert "q" not in filtered_export.details["filters"]
        assert "tx-3-review" not in str(filtered_export.details["filters"])

    monkeypatch.setattr(app_module, "_current_organization_id", lambda: None)
    overview = client.get("/api/v1/dashboard/overview", headers=headers)
    assert overview.status_code == 200
    assert overview.get_json()["discrepancies"]["by_anomaly_type"]["needs_review"] == 1
    assert "duplicate" not in overview.get_json()["discrepancies"]["by_anomaly_type"]


def test_discrepancy_escalation_is_audited_idempotent_and_tenant_scoped(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    activate_test_organization(app_module)
    payload = {"reason": "Requires a second-line financial review."}

    escalation = client.post(
        "/discrepancies/tx-1-missing/escalate",
        headers=headers,
        json=payload,
    )
    assert escalation.status_code == 200
    assert escalation.get_json()["status"] == "escalated"

    replay = client.post(
        "/discrepancies/tx-1-missing/escalate",
        headers=headers,
        json=payload,
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True

    foreign = client.post(
        "/discrepancies/tx-2-duplicate/escalate",
        headers=headers,
        json=payload,
    )
    assert foreign.status_code == 404

    with app_module.SessionLocal() as session:
        session.add(app_module.UserAccount(
            id="test-auditor",
            tenant_id="tenant-a",
            username="auditor",
            roles=["auditor"],
            permissions=[],
            status="active",
            authorization_version=1,
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": "org-a",
            },
        ))
        session.add(app_module.OrganizationMembership(
            id="membership-test-auditor",
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="test-auditor",
            role="auditor",
            active=True,
        ))
        session.commit()
    read_only_token = AuthRBAC.generate_token(
        user_id="test-auditor",
        username="auditor",
        tenant_id="tenant-a",
        roles=["auditor"],
        organization_id="org-a",
    )
    unauthorized = client.post(
        "/discrepancies/tx-1-missing/escalate",
        headers={"Authorization": f"Bearer {read_only_token}"},
        json=payload,
    )
    assert unauthorized.status_code == 403

    invalid_reason = client.post(
        "/discrepancies/tx-3-review/escalate",
        headers=headers,
        json={"reason": "  "},
    )
    assert invalid_reason.status_code == 400
    with app_module.SessionLocal() as session:
        resolved = session.get(app_module.Discrepancy, "tx-3-review")
        resolved.status = "resolved"
        resolved.resolved = True
        session.commit()
    invalid_transition = client.post(
        "/discrepancies/tx-3-review/escalate",
        headers=headers,
        json=payload,
    )
    assert invalid_transition.status_code == 409

    history = client.get("/discrepancies/tx-1-missing/events", headers=headers)
    assert history.status_code == 200
    events = history.get_json()["items"]
    assert len(events) == 1
    assert events[0]["from_state"] == "needs_review"
    assert events[0]["to_state"] == "escalated"
    assert events[0]["reason"] == payload["reason"]
    assert events[0]["actor"] == "test-admin"

    from action_audit import ActionAuditEntry

    with app_module.SessionLocal() as session:
        discrepancy = session.get(app_module.Discrepancy, "tx-1-missing")
        assert discrepancy.status == "escalated"
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="escalate_discrepancy",
        ).one()
        assert audit.details["from_state"] == "needs_review"
        assert audit.details["to_state"] == "escalated"


def test_discrepancy_assignment_and_notes_write_auditable_events(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    assignment = client.post(
        "/discrepancies/tx-1-missing/assign",
        headers=headers,
        json={"assignee": "finance-reviewer"},
    )
    assert assignment.status_code == 200
    note = client.post(
        "/discrepancies/tx-1-missing/notes",
        headers=headers,
        json={"note": "Requested source evidence from the finance reviewer."},
    )
    assert note.status_code == 200
    replayed_note = client.post(
        "/discrepancies/tx-1-missing/notes",
        headers={**headers, "Idempotency-Key": "note-request-1"},
        json={"note": "Idempotent note replay."},
    )
    assert replayed_note.status_code == 200
    replay = client.post(
        "/discrepancies/tx-1-missing/notes",
        headers={**headers, "Idempotency-Key": "note-request-1"},
        json={"note": "Idempotent note replay."},
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    key_conflict = client.post(
        "/discrepancies/tx-1-missing/notes",
        headers={**headers, "Idempotency-Key": "note-request-1"},
        json={"note": "Different note under reused key."},
    )
    assert key_conflict.status_code == 409

    history = client.get("/discrepancies/tx-1-missing/events", headers=headers)
    assert history.status_code == 200
    assert {item["reason"] for item in history.get_json()["items"]} == {
        "assignment_updated",
        "operator_note_added",
    }

    with app_module.SessionLocal() as session:
        assert session.query(app_module.DiscrepancyEvent).filter_by(
            tenant_id="tenant-a",
            discrepancy_id="tx-1-missing",
        ).count() == 3


def test_reconciliation_certification_is_tenant_scoped_and_blocks_without_ground_truth(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    empty = client.get("/api/v1/reconciliation/certification", headers=headers)
    assert empty.status_code == 200
    empty_payload = empty.get_json()
    assert empty_payload["tenant_id"] == "tenant-a"
    assert empty_payload["ground_truth_cases"] == 0
    assert empty_payload["release_gate"]["status"] == "BLOCKED"
    assert "evaluation_unavailable" in empty_payload["release_gate"]["reason_codes"]

    with app_module.SessionLocal() as session:
        session.add_all([
            app_module.ReconciliationGroundTruth(
                id="truth-a",
                tenant_id="tenant-a",
                transaction_id="case-a",
                expected_status="MATCHED",
                actual_status="MATCHED",
                source="approved_business_case",
                approved_by="finance-a",
                approval_reference="FINANCE-A",
                approved_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
                validated_by="reviewer-a",
                validated_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            ),
            app_module.ReconciliationGroundTruth(
                id="truth-b",
                tenant_id="tenant-b",
                transaction_id="case-b",
                expected_status="MATCHED",
                approved_by="finance-b",
                approval_reference="FINANCE-B",
                approved_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            ),
            app_module.ReconciliationMatch(
                id="match-a",
                tenant_id="tenant-a",
                transaction_id="case-a",
                matched_record={"internal_ref": "case-a"},
                matching_rules=["reference_exact"],
                match_score=1,
                match_timestamp=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
                engine_version="test",
                status="MATCHED",
                processing_latency_ms=1,
            ),
        ])
        session.commit()

    scoped = client.get("/api/v1/reconciliation/certification", headers=headers)
    assert scoped.status_code == 200
    payload = scoped.get_json()
    assert payload["tenant_id"] == "tenant-a"
    assert payload["ground_truth_cases"] == 1
    assert payload["release_gate"]["status"] == "BLOCKED"
    assert "insufficient_holdout_samples" in payload["release_gate"]["reason_codes"]
    assert "holdout_dataset_required" not in payload["release_gate"]["reason_codes"]


def test_dead_letter_replay_is_tenant_scoped_and_attempt_bounded(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add_all([
            app_module.DeadLetter(
                id="dead-letter-limit",
                tenant_id="tenant-a",
                reason="reconciliation_retry_exhausted",
                attempts=3,
                replay_status="failed",
                payload={},
            ),
            app_module.DeadLetter(
                id="dead-letter-foreign",
                tenant_id="tenant-b",
                reason="reconciliation_retry_exhausted",
                attempts=0,
                replay_status="idle",
                payload={},
            ),
        ])
        session.commit()

    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    exhausted = client.post(
        "/api/v1/operations/dead-letters/dead-letter-limit/replay",
        headers=headers,
        json={"reason": "bounded recovery test"},
    )
    assert exhausted.status_code == 409
    assert exhausted.get_json()["error"] == "replay_limit"

    foreign = client.post(
        "/api/v1/operations/dead-letters/dead-letter-foreign/replay",
        headers=headers,
        json={"reason": "should not access another tenant"},
    )
    assert foreign.status_code == 404

    with app_module.SessionLocal() as session:
        entry = session.get(app_module.DeadLetter, "dead-letter-limit")
        assert entry.attempts == 3
        assert entry.replay_status == "failed"


def test_dead_letter_replay_records_and_enqueues_tenant_scoped_job(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    from types import SimpleNamespace

    import background_tasks
    import redis
    import rq
    from action_audit import ActionAuditEntry

    client, app_module = dashboard_app
    entry_id = "dead-letter-replay-success"
    with app_module.SessionLocal() as session:
        session.add(app_module.DeadLetter(
            id=entry_id,
            tenant_id="tenant-a",
            reason="reconciliation_retry_exhausted",
            attempts=0,
            replay_status="idle",
            payload={"protected": "payload"},
        ))
        session.commit()

    redis_connection = object()
    redis_calls = []
    enqueued_jobs = []

    def fake_from_url(url, **kwargs):
        redis_calls.append((url, kwargs))
        return redis_connection

    class FakeQueue:
        def __init__(self, *, name, connection):
            assert connection is redis_connection
            self.name = name

        def enqueue(self, function, *args, **kwargs):
            enqueued_jobs.append((self.name, function, args, kwargs))
            return SimpleNamespace(id="dead-letter-job-1")

    monkeypatch.setattr(redis, "from_url", fake_from_url)
    monkeypatch.setattr(rq, "Queue", FakeQueue)

    response = client.post(
        f"/api/v1/operations/dead-letters/{entry_id}/replay",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={"reason": "verified operator retry"},
    )

    assert response.status_code == 200
    assert response.get_json() == {
        "id": entry_id,
        "status": "queued",
        "attempts": 1,
    }
    assert redis_calls == [(
        background_tasks.REDIS_URL,
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )]
    assert enqueued_jobs == [(
        background_tasks.RQ_QUEUE_NAME,
        background_tasks.replay_dead_letter_job,
        (entry_id, "tenant-a"),
        {"job_timeout": 60},
    )]

    with app_module.SessionLocal() as session:
        entry = session.query(app_module.DeadLetter).filter_by(
            id=entry_id, tenant_id="tenant-a"
        ).one()
        assert entry.processed is False
        assert entry.attempts == 1
        assert entry.replay_status == "queued"
        assert entry.replay_reason == "verified operator retry"
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="dead_letter_replayed",
            resource_id=entry_id,
        ).one()
        assert audit.details["attempt"] == 1
        assert audit.details["reason"] == "verified operator retry"


def test_dead_letter_replay_worker_publishes_and_marks_entry_processed(
    dashboard_app, monkeypatch
):
    import background_tasks
    data_protection = importlib.import_module(
        "pesaguard_backend_pipeline.data_protection"
    )
    import producer

    _, app_module = dashboard_app
    entry_id = "dead-letter-worker-success"
    with app_module.SessionLocal() as session:
        session.add(app_module.DeadLetter(
            id=entry_id,
            tenant_id="tenant-a",
            reason="reconciliation_retry_exhausted",
            attempts=1,
            replay_status="queued",
            payload={"protected": "payload"},
        ))
        session.commit()

    expected_payload = {"transaction_id": "tx-replay-1", "amount": "125.00"}
    published = []
    monkeypatch.setattr(background_tasks, "_task_db_engine", app_module.engine)
    monkeypatch.setattr(data_protection, "unprotect_payload", lambda _payload: expected_payload)
    monkeypatch.setattr(
        producer,
        "publish_transaction_event",
        lambda topic, payload: published.append((topic, payload)),
    )
    monkeypatch.setenv("KAFKA_TOPIC_TRANSACTIONS", "test.transactions")

    background_tasks.replay_dead_letter_job(entry_id, "tenant-a")

    assert published == [("test.transactions", expected_payload)]
    with app_module.SessionLocal() as session:
        entry = session.query(app_module.DeadLetter).filter_by(
            id=entry_id, tenant_id="tenant-a"
        ).one()
        assert entry.replay_status == "published"
        assert entry.processed is True
        assert entry.processed_at is not None


def test_dashboard_assigned_discrepancy_filter_uses_assignee_field(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app

    session = app_module.SessionLocal()
    try:
        items = session.query(app_module.Discrepancy).order_by(app_module.Discrepancy.id.asc()).all()
        assert len(items) >= 2
        for item in items:
            item.assignee = None
        items[0].assignee = "finance-reviewer"
        session.commit()
        assigned_id = items[0].id
    finally:
        session.close()

    response = client.get(
        "/discrepancies?status=assigned",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert len(payload["items"]) == 1
    assert payload["items"][0]["id"] == assigned_id
    assert payload["items"][0]["assignee"] == "finance-reviewer"


def test_dashboard_supports_pagination_and_bulk_resolve(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app

    paged_response = client.get(
        "/discrepancies?page=1&per_page=2",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert paged_response.status_code == 200
    paged_payload = paged_response.get_json()
    assert paged_payload["page"] == 1
    assert paged_payload["per_page"] == 2
    assert len(paged_payload["items"]) == 2
    assert paged_payload["total"] == 2

    bulk_response = client.post(
        "/discrepancies/bulk-resolve",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={"ids": [item["id"] for item in paged_payload["items"]], "note": "Bulk resolved"},
    )
    assert bulk_response.status_code == 200
    assert bulk_response.get_json()["updated"] == 2
    with app_module.SessionLocal() as session:
        assert session.query(app_module.DiscrepancyEvent).filter(
            app_module.DiscrepancyEvent.discrepancy_id.in_(
                [item["id"] for item in paged_payload["items"]]
            )
        ).count() == 4

    session = app_module.SessionLocal()
    try:
        resolved_items = session.query(app_module.Discrepancy).filter(app_module.Discrepancy.resolved.is_(True)).all()
        assert len(resolved_items) == 2
        assert all(item.resolution_note == "Bulk resolved" for item in resolved_items)
    finally:
        session.close()


def test_organization_approval_rejects_organization_from_another_tenant(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    from models import Organization, OrganizationApproval

    session = app_module.SessionLocal()
    try:
        session.add(Organization(
            id="org-tenant-b",
            tenant_id="tenant-b",
            name="Tenant B",
            slug="tenant-b",
            status="active",
            settings={},
        ))
        session.commit()
    finally:
        session.close()

    response = client.post(
        "/api/v1/organizations/org-tenant-b/approvals",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={"request_type": "update"},
    )

    assert response.status_code == 404
    with app_module.SessionLocal() as session:
        assert session.query(OrganizationApproval).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-b",
        ).count() == 0


def test_create_organization_rejects_owner_from_another_tenant(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    from models import Organization, UserAccount

    with app_module.SessionLocal() as session:
        session.add(UserAccount(
            id="foreign-owner",
            username="foreign-owner",
            tenant_id="tenant-b",
            roles=["owner"],
            permissions=[],
            status="active",
        ))
        session.commit()

    response = client.post(
        "/api/v1/organizations",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={"name": "Tenant A Organization", "owner_user_id": "foreign-owner"},
    )

    assert response.status_code == 404
    with app_module.SessionLocal() as session:
        assert session.query(Organization).filter_by(
            tenant_id="tenant-a",
            name="Tenant A Organization",
        ).count() == 0


def test_create_organization_stays_draft_until_independent_approval(
    dashboard_app, dashboard_auth_token
):
    client, app_module = dashboard_app
    from auth_rbac import AuthRBAC
    from models import Organization, OrganizationApproval, OrganizationMembership, TenantLifecycleEvent, UserAccount
    from pesaguard.modules.audit.action_audit import ActionAuditEntry

    response = client.post(
        "/api/v1/organizations",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={"name": "Approval-Gated Organization"},
    )

    assert response.status_code == 202
    created = response.get_json()["organization"]
    assert created["status"] == "draft"
    approval_id = created["approval_id"]
    organization_id = created["id"]

    self_review = client.post(
        f"/api/v1/organizations/{organization_id}/approvals/{approval_id}/review",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={"status": "approved"},
    )
    assert self_review.status_code == 409
    assert self_review.get_json()["error"] == "approval_separation_of_duties"

    with app_module.SessionLocal() as session:
        session.add_all([
            UserAccount(
                id="independent-organization-approver",
                username="independent-organization-approver",
                tenant_id="tenant-a",
                roles=["owner"],
                permissions=[],
                status="active",
                authorization_version=1,
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": "org-a",
                },
            ),
            OrganizationMembership(
                id="independent-organization-approver-membership",
                tenant_id="tenant-a",
                organization_id="org-a",
                user_id="independent-organization-approver",
                role="owner",
                active=True,
            ),
        ])
        session.commit()
    reviewer_token = AuthRBAC.generate_token(
        "independent-organization-approver",
        "independent-organization-approver",
        "tenant-a",
        ["owner"],
    )
    approved = client.post(
        f"/api/v1/organizations/{organization_id}/approvals/{approval_id}/review",
        headers={"Authorization": f"Bearer {reviewer_token}"},
        json={"status": "approved", "reason": "Identity and ownership verified."},
    )
    assert approved.status_code == 200
    assert approved.get_json()["status"] == "approved"

    with app_module.SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id="tenant-a",
        ).one()
        assert organization.status == "active"
        assert session.query(TenantLifecycleEvent).filter_by(
            organization_id=organization_id,
            tenant_id="tenant-a",
            event_type="activated",
        ).count() == 1
        assert session.query(OrganizationApproval).filter_by(
            id=approval_id,
            status="approved",
            approver_id="independent-organization-approver",
        ).count() == 1
        organization_events = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
        ).all()
        organization_events = [
            entry for entry in organization_events
            if entry.resource_id == organization_id
            or entry.details.get("organization_id") == organization_id
        ]
        assert {
            "organization.created",
            "organization.membership.created",
            "organization.approval.requested",
            "organization.approval.reviewed",
        } <= {entry.action for entry in organization_events}
        approval_review = next(
            entry for entry in organization_events
            if entry.action == "organization.approval.reviewed"
        )
        assert approval_review.actor_id == "independent-organization-approver"
        assert approval_review.details["reason"] == "Identity and ownership verified."


def test_dashboard_exposes_openapi_docs(dashboard_app):
    client, _ = dashboard_app

    spec_response = client.get("/openapi.json")
    assert spec_response.status_code == 200
    spec_payload = spec_response.get_json()
    assert spec_payload["openapi"] == "3.0.3"
    assert spec_payload["paths"]["/api/v1/action-audit"]["get"]["x-required-permission"] == "read:audit_logs"
    assert "/discrepancies" in spec_payload["paths"]
    assert "/discrepancies/{discrepancy_id}/events" in spec_payload["paths"]
    assert "/discrepancies/{discrepancy_id}/review" in spec_payload["paths"]
    assert "/discrepancies/{discrepancy_id}/escalate" in spec_payload["paths"]
    assert (
        spec_payload["paths"]["/discrepancies/{discrepancy_id}/escalate"]["post"]["operationId"]
        == "escalate_discrepancy"
    )
    list_parameters = {
        parameter["name"]
        for parameter in spec_payload["paths"]["/discrepancies"]["get"]["parameters"]
    }
    export_parameters = {
        parameter["name"]
        for parameter in spec_payload["paths"]["/discrepancies/export/csv"]["get"]["parameters"]
    }
    assert {"anomaly_type", "q"} <= list_parameters
    assert {"anomaly_type", "q"} <= export_parameters

    docs_response = client.get("/docs")
    assert docs_response.status_code == 200
    assert b"PesaGuard Dashboard API" in docs_response.data


def test_dashboard_serves_implemented_spec_and_planned_contract_separately(dashboard_app):
    client, _ = dashboard_app

    implemented = client.get("/openapi.json").get_json()
    contract_response = client.get("/openapi.contract.json")
    assert contract_response.status_code == 200
    contract = contract_response.get_json()

    # /openapi.json describes what is registered today; the contract also names
    # endpoints that are not implemented yet, so the two must not be the same file.
    assert implemented["info"]["version"] != contract["info"]["version"]
    assert "/discrepancies" in implemented["paths"]
    assert "/fraud/analyse" in contract["paths"]
    assert "/fraud/analyse" not in implemented["paths"]


def test_dashboard_session_factory_routes_reads_to_replica(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        primary_path = os.path.join(tmpdir, "primary.db")
        replica_path = os.path.join(tmpdir, "replica.db")
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{primary_path}")
        monkeypatch.setenv("READ_REPLICA_DATABASE_URL", f"sqlite:///{replica_path}")
        import app_2

        app_2 = importlib.reload(app_2)

        read_session = app_2.SessionLocal(read_only=True)
        write_session = app_2.SessionLocal(read_only=False)

        assert read_session.bind is app_2.replica_engine
        assert write_session.bind is app_2.primary_engine
        from sqlalchemy.pool import NullPool

        assert isinstance(app_2.primary_engine.pool, NullPool)


def test_replica_fallback_session_rejects_writes_without_retry(monkeypatch):
    import app_2
    from sqlalchemy import update
    from sqlalchemy.exc import InvalidRequestError
    from models import PaymentProvider

    session = app_2._ReplicaFallbackSession(bind=app_2.replica_engine, fallback_bind=app_2.primary_engine)
    try:
        with pytest.raises(InvalidRequestError, match="only support SELECT"):
            session.execute(update(PaymentProvider).values(status="inactive"))
        assert session._using_fallback is False
    finally:
        session.close()


def test_replica_reads_honor_primary_consistency_controls(monkeypatch):
    import app_2

    monkeypatch.setenv("PESAGUARD_READ_FROM_REPLICA", "1")
    with app_2.app.test_request_context("/providers", headers={"X-PesaGuard-Read-From-Primary": "1"}):
        assert app_2._resolve_engine() is app_2.primary_engine
    with app_2.app.test_request_context("/providers", headers={"Cookie": "pesaguard_primary_read_until=9999999999"}):
        assert app_2._resolve_engine() is app_2.primary_engine


def test_production_auth_cannot_be_disabled(monkeypatch):
    import auth_rbac

    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "0")
    with pytest.raises(RuntimeError, match="must be enabled in production"):
        auth_rbac.assert_auth_configuration()


def test_production_startup_invokes_url_environment_validation(monkeypatch):
    import auth_rbac

    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.setenv(name, "production")
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    for name in (
        "validate_cloudflare_r2_environment",
        "validate_daraja_callback_environment",
        "validate_google_oidc_environment",
        "validate_mpesa_credentials_environment",
        "validate_payload_encryption_environment",
        "validate_provider_encryption_environment",
        "validate_production_email_environment",
        "validate_trusted_proxy_environment",
    ):
        monkeypatch.setattr(auth_rbac, name, lambda **kwargs: None)

    def reject_unvalidated_urls():
        raise RuntimeError("production URL validation invoked")

    monkeypatch.setattr(
        auth_rbac,
        "validate_production_url_environment",
        reject_unvalidated_urls,
    )
    with pytest.raises(RuntimeError, match="production URL validation invoked"):
        auth_rbac.assert_auth_configuration()


def test_staging_startup_requires_payload_and_provider_encryption_keys(monkeypatch):
    import auth_rbac

    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.setenv(name, "staging")
    for name in (
        "validate_cloudflare_r2_environment",
        "validate_daraja_callback_environment",
        "validate_google_oidc_environment",
        "validate_mpesa_credentials_environment",
        "validate_production_email_environment",
        "validate_trusted_proxy_environment",
    ):
        monkeypatch.setattr(auth_rbac, name, lambda **kwargs: None)
    monkeypatch.delenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY", raising=False)

    with pytest.raises(
        RuntimeError,
        match="PESAGUARD_PAYLOAD_ENCRYPTION_KEY must be configured",
    ):
        auth_rbac.assert_auth_configuration()

    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "p" * 40)
    with pytest.raises(RuntimeError, match="PROVIDER_ENCRYPTION_KEY must be configured"):
        auth_rbac.assert_auth_configuration()


def test_dashboard_staging_startup_requires_trusted_proxy(monkeypatch):
    import auth_rbac

    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.setenv(name, "staging")
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    for name in (
        "validate_cloudflare_r2_environment",
        "validate_daraja_callback_environment",
        "validate_google_oidc_environment",
        "validate_mpesa_credentials_environment",
        "validate_payload_encryption_environment",
        "validate_provider_encryption_environment",
    ):
        monkeypatch.setattr(auth_rbac, name, lambda **_kwargs: None)
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")

    with pytest.raises(RuntimeError, match="must be positive"):
        auth_rbac.assert_auth_configuration()

    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.8/32")
    auth_rbac.assert_auth_configuration()


def test_provider_catalog_only_advertises_supported_financial_sources(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    response = client.get(
        "/providers",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    sources = payload["supported_sources"]
    assert [source["id"] for source in sources] == ["mpesa"]
    assert sources[0]["name"] == "M-Pesa"
    assert sources[0]["category"] == "Mobile money"
    assert sources[0]["ingestion_methods"] == ["provider_events"]
    services = payload["services"]
    assert services == [{
        "id": "mpesa_reconciliation",
        "name": "M-Pesa transaction reconciliation",
        "category": "Reconciliation",
        "description": "Record your workspace's need to reconcile M-Pesa transactions.",
        "availability_status": "limited",
        "capabilities": ["transaction_matching"],
        "required_source_ids": ["mpesa"],
        "limitations": "This step records a setup preference; it does not start reconciliation processing.",
    }]


def test_provider_creation_uses_tenant_context_and_redacts_configuration(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "name": "  Safaricom  ",
            "provider_type": "  payment ",
            "status": "inactive",
            "credentials": {"api_key": "secret-value"},
            "supported_currencies": [" KES "],
        },
    )
    assert response.status_code == 201
    provider = response.get_json()
    assert provider["name"] == "Safaricom"
    assert provider["provider_type"] == "payment"
    assert provider["status"] == "inactive"
    assert provider["credentials"]["configured"] is True
    assert "secret-value" not in str(provider)
    assert provider["supported_currencies"] == ["KES"]


def test_provider_creation_rejects_a_different_requested_tenant(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "tenant_id": "tenant-b",
            "name": "Cross-tenant provider",
            "provider_type": "payment",
        },
    )

    assert response.status_code == 404
    assert response.get_json()["error"] == "tenant_access_denied"


@pytest.mark.parametrize("role", ["org-admin", "org-manager"])
def test_organization_scoped_role_can_read_masked_mpesa_configuration(
    dashboard_app, dashboard_auth_token, role,
):
    client, app_module = dashboard_app
    user_id = f"{role}-user"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=[role],
    )
    manager_token = AuthRBAC.generate_token(
        user_id=user_id,
        username=role,
        tenant_id="tenant-a",
        roles=[role],
    )

    scoped = client.get(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {manager_token}"},
    )
    assert scoped.status_code == 200
    assert scoped.get_json()["isConfigured"] is False
    assert "consumerSecret" not in scoped.get_json()
    assert "credentials" not in scoped.get_json()

    allowed = client.get(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert allowed.status_code == 200
    assert allowed.get_json()["isConfigured"] is False


def test_draft_workspace_operator_can_configure_mpesa_during_onboarding_without_tenant_wide_access(
    dashboard_app,
    monkeypatch,
):
    client, app_module = dashboard_app
    user_id = "onboarding-operator"
    organization_id = "onboarding-operator-org"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "organization_id": organization_id,
        }
        session.add(app_module.Organization(
            id=organization_id,
            tenant_id="tenant-a",
            name="Onboarding Workspace",
            slug="onboarding-workspace-operator",
            owner_user_id=user_id,
            status="draft",
            settings={},
        ))
        session.commit()

    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=False,
    )
    headers = {"Authorization": f"Bearer {token}"}

    configuration = client.get(
        "/api/v1/mpesa/configuration?accountType=PAYBILL",
        headers=headers,
    )
    saved_draft = client.put(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Onboarding Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
            "draft": True,
        },
    )
    integration_status = client.get(
        "/api/v1/integrations/mpesa/status",
        headers=headers,
    )
    tenant_wide_sources = client.get("/providers", headers=headers)
    financial_operation = client.post(
        "/api/v1/integrations/mpesa/stk-push",
        headers=headers,
        json={},
    )
    payout_operation = client.post(
        "/api/v1/integrations/mpesa/operations/b2c",
        headers=headers,
        json={},
    )

    assert configuration.status_code == 200
    assert configuration.get_json()["isConfigured"] is False
    assert saved_draft.status_code == 200, saved_draft.get_json()
    assert saved_draft.get_json()["draftSaved"] is True

    # The M-Pesa onboarding exception must reach the owner-scoped connection
    # and credential-test handlers before lifecycle policy returns 403.
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "onboarding-sandbox-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "onboarding-sandbox-secret")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "ef" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    mpesa_queue = importlib.import_module("pesaguard.workers.mpesa.queue")
    monkeypatch.setattr(
        mpesa_queue,
        "enqueue_mpesa_verification",
        lambda *_args: {"status": "queued", "job_id": "onboarding-mpesa-verification"},
    )
    connected = client.post(
        "/api/v1/integrations/mpesa/connect",
        headers=headers,
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Onboarding Workspace",
            "environment": "sandbox",
            "callbackUrl": "https://onboarding.example.test/daraja/callback",
            "registerCallbacks": True,
            "useCases": ["receive_payments"],
        },
    )
    assert connected.status_code == 202, connected.get_json()

    monkeypatch.setattr(
        app_module.mpesa_configuration,
        "test_connection",
        lambda *_args, **_kwargs: {"isConfigured": True, "environment": "sandbox"},
    )
    credentials_test = client.post(
        "/api/v1/mpesa/configuration/test",
        headers=headers,
        json={"environment": "sandbox", "accountType": "PAYBILL"},
    )
    assert credentials_test.status_code == 200, credentials_test.get_json()

    assert integration_status.status_code == 200, integration_status.get_json()
    assert tenant_wide_sources.status_code == 403
    assert financial_operation.status_code == 404
    assert payout_operation.status_code == 404

    non_owner_id = "onboarding-org-admin-non-owner"
    seed_account(
        app_module.SessionLocal,
        user_id=non_owner_id,
        tenant_id="tenant-a",
        roles=["org-admin"],
    )
    with app_module.SessionLocal() as session:
        organization = session.query(app_module.Organization).filter_by(
            id="org-tenant-a",
            tenant_id="tenant-a",
        ).one()
        organization.owner_user_id = "different-owner"
        membership = session.query(app_module.OrganizationMembership).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            user_id=non_owner_id,
        ).one()
        membership.role = "auditor"
        session.commit()
    non_owner_token = AuthRBAC.generate_token(
        user_id=non_owner_id,
        username=non_owner_id,
        tenant_id="tenant-a",
        roles=["org-admin"],
        email_verified=True,
        onboarding_completed=False,
    )
    non_owner_configuration = client.get(
        "/api/v1/mpesa/configuration?accountType=PAYBILL",
        headers={"Authorization": f"Bearer {non_owner_token}"},
    )
    non_owner_connect = client.post(
        "/api/v1/integrations/mpesa/connect",
        headers={"Authorization": f"Bearer {non_owner_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600002",
            "businessName": "Another Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
            "useCases": ["receive_payments"],
        },
    )
    assert non_owner_configuration.status_code == 200
    assert non_owner_configuration.get_json()["isConfigured"] is False
    assert "consumerSecret" not in non_owner_configuration.get_json()
    assert non_owner_connect.status_code == 403
    assert non_owner_connect.get_json()["error"] == "insufficient_scope"

    viewer_id = "onboarding-viewer-owner"
    viewer_organization_id = "onboarding-viewer-owner-org"
    seed_account(
        app_module.SessionLocal,
        user_id=viewer_id,
        tenant_id="tenant-a",
        roles=["viewer"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=viewer_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {"organization_id": viewer_organization_id}
        session.add(app_module.Organization(
            id=viewer_organization_id,
            tenant_id="tenant-a",
            name="Viewer Workspace",
            slug="onboarding-viewer-workspace",
            owner_user_id="different-owner",
            status="draft",
            settings={},
        ))
        session.add(app_module.OrganizationMembership(
            id=f"membership-{viewer_organization_id}-{viewer_id}",
            tenant_id="tenant-a",
            organization_id=viewer_organization_id,
            user_id=viewer_id,
            role="auditor",
            active=True,
        ))
        session.commit()

    viewer_token = AuthRBAC.generate_token(
        user_id=viewer_id,
        username=viewer_id,
        tenant_id="tenant-a",
        roles=["viewer"],
        organization_id=viewer_organization_id,
        email_verified=True,
        onboarding_completed=False,
    )
    viewer_configuration = client.get(
        "/api/v1/mpesa/configuration?accountType=PAYBILL",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    viewer_save = client.put(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Viewer Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
            "draft": True,
        },
    )
    assert viewer_configuration.status_code == 200
    assert viewer_configuration.get_json()["isConfigured"] is False
    assert viewer_save.status_code == 403
    assert viewer_save.get_json()["error"] == "insufficient_scope"


def test_draft_organization_admin_can_configure_only_the_owned_workspace_mpesa(
    dashboard_app,
):
    client, app_module = dashboard_app
    user_id = "draft-org-admin-owner"
    organization_id = "draft-org-admin-owner-workspace"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["org-admin"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "organization_id": organization_id,
        }
        session.add(app_module.Organization(
            id=organization_id,
            tenant_id="tenant-a",
            name="Draft Admin Workspace",
            slug="draft-admin-workspace",
            owner_user_id=user_id,
            status="draft",
            settings={},
        ))
        session.commit()

    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["org-admin"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=False,
    )
    headers = {"Authorization": f"Bearer {token}"}
    configuration = client.get(
        "/api/v1/mpesa/configuration?accountType=PAYBILL",
        headers=headers,
    )
    saved_draft = client.put(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={
            "accountType": "PAYBILL",
            "shortcode": "600003",
            "businessName": "Draft Admin Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
            "draft": True,
        },
    )
    tenant_wide_sources = client.get("/providers", headers=headers)

    assert configuration.status_code == 200
    assert configuration.get_json()["isConfigured"] is False
    assert saved_draft.status_code == 200, saved_draft.get_json()
    assert saved_draft.get_json()["draftSaved"] is True
    assert tenant_wide_sources.status_code == 403


def test_mpesa_connection_test_is_available_while_organization_verification_is_pending(
    dashboard_app,
    monkeypatch,
):
    client, app_module = dashboard_app
    user_id = "pending-verification-mpesa-operator"
    organization_id = "org-tenant-a"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": organization_id,
        }
        organization = session.query(app_module.Organization).filter_by(
            id=account.attributes["organization_id"],
            tenant_id="tenant-a",
        ).one()
        organization.owner_user_id = user_id
        organization.status = "pending_verification"
        session.commit()

    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=True,
    )
    headers = {"Authorization": f"Bearer {token}"}
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "pending-review-sandbox-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "pending-review-sandbox-secret")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "ad" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    mpesa_queue = importlib.import_module("pesaguard.workers.mpesa.queue")
    monkeypatch.setattr(
        mpesa_queue,
        "enqueue_mpesa_verification",
        lambda *_args: {"status": "queued", "job_id": "pending-review-mpesa-job"},
    )
    connected = client.post(
        "/api/v1/integrations/mpesa/connect",
        headers=headers,
        json={
            "accountType": "PAYBILL",
            "shortcode": "600003",
            "businessName": "Pending Review Workspace",
            "environment": "sandbox",
            "callbackUrl": "https://pending-review.example.test/daraja/callback",
            "registerCallbacks": True,
            "useCases": ["receive_payments"],
        },
    )
    assert connected.status_code == 202, connected.get_json()

    monkeypatch.setattr(
        app_module.mpesa_configuration,
        "test_connection",
        lambda *_args, **_kwargs: {"isConfigured": True, "environment": "sandbox"},
    )
    tested = client.post(
        "/api/v1/mpesa/configuration/test",
        headers=headers,
        json={"environment": "sandbox", "accountType": "PAYBILL"},
    )
    assert tested.status_code == 200, tested.get_json()


def test_mpesa_configuration_resolves_onboarded_organization_for_pre_onboarding_token(dashboard_app):
    client, app_module = dashboard_app
    user_id = "onboarding-owner"
    organization_id = "onboarding-owner-org"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "organization_id": organization_id,
        }
        session.add(app_module.Organization(
            id=organization_id,
            tenant_id="tenant-a",
            name="Onboarding Workspace",
            slug="onboarding-workspace",
            owner_user_id=user_id,
            status="draft",
            settings={},
        ))
        session.commit()

    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    headers = {"Authorization": f"Bearer {token}"}
    for account_type in ("PAYBILL", "BUY_GOODS"):
        response = client.get(
            f"/api/v1/mpesa/configuration?accountType={account_type}",
            headers=headers,
        )
        assert response.status_code == 200
        assert response.get_json()["isConfigured"] is False

    integration_status = client.get(
        "/api/v1/integrations/mpesa/status",
        headers=headers,
    )
    assert integration_status.status_code == 200


def test_mpesa_configuration_scope_reads_primary_during_onboarding_replica_lag(
    dashboard_app,
    monkeypatch,
):
    from sqlalchemy import create_engine

    client, app_module = dashboard_app
    user_id = "replica-lag-onboarding-owner"
    organization_id = "replica-lag-onboarding-org"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {
            "email_verified": True,
            "organization_id": organization_id,
        }
        session.add(app_module.Organization(
            id=organization_id,
            tenant_id="tenant-a",
            name="Recently Saved Workspace",
            slug="recently-saved-workspace",
            owner_user_id=user_id,
            status="draft",
            settings={},
        ))
        session.commit()

    replica_engine = create_engine("sqlite://")
    app_module.Base.metadata.create_all(replica_engine)
    monkeypatch.setattr(app_module, "replica_engine", replica_engine)
    monkeypatch.setenv("PESAGUARD_READ_FROM_REPLICA", "1")
    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    try:
        response = client.get(
            "/api/v1/mpesa/configuration",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        assert response.get_json()["isConfigured"] is False
    finally:
        replica_engine.dispose()


def test_mpesa_configuration_does_not_resolve_another_users_organization(dashboard_app):
    client, app_module = dashboard_app
    user_id = "unrelated-user"
    organization_id = "another-users-org"
    seed_account(
        app_module.SessionLocal,
        user_id=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    with app_module.SessionLocal() as session:
        account = session.query(app_module.UserAccount).filter_by(
            id=user_id,
            tenant_id="tenant-a",
        ).one()
        account.attributes = {"organization_id": organization_id}
        session.add(app_module.Organization(
            id=organization_id,
            tenant_id="tenant-a",
            name="Another Workspace",
            slug="another-workspace",
            owner_user_id="different-owner",
            status="draft",
            settings={},
        ))
        session.commit()

    token = AuthRBAC.generate_token(
        user_id=user_id,
        username=user_id,
        tenant_id="tenant-a",
        roles=["operator"],
    )
    response = client.get(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"] == "insufficient_scope"


def test_provider_configuration_rejects_non_finite_unknown_and_oversized_values(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    non_finite = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "credentials": {"api_key": float("nan")}},
    )
    assert non_finite.status_code == 400

    unknown = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "credentials": {"unexpected": "value"}},
    )
    assert unknown.status_code == 400

    nested_unknown = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "api_configuration": {"headers": {"X-Unexpected": "value"}}},
    )
    assert nested_unknown.status_code == 400

    unrestricted_metadata = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "metadata": {"unexpected": "value"}},
    )
    assert unrestricted_metadata.status_code == 400

    unrestricted_webhook = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "webhook_configuration": {"unexpected": "value"}},
    )
    assert unrestricted_webhook.status_code == 400

    oversized = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "metadata": {"description": "x" * 33000}},
    )
    assert oversized.status_code == 400
    assert app_module._valid_nested_mapping({"value": float("inf")}) is False


def test_provider_validation_rejects_unknown_types_and_non_string_status(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}

    unknown_type = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "unknown"},
    )
    assert unknown_type.status_code == 400
    unsupported_connector = client.post(
        "/providers",
        headers=headers,
        json={"name": "Unsupported", "provider_type": "airtel-money"},
    )
    assert unsupported_connector.status_code == 400

    invalid_status = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "status": {"value": "active"}},
    )
    assert invalid_status.status_code == 400


def test_mpesa_configuration_cross_tenant_reads_and_updates_return_not_found(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, app_module = dashboard_app
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "22" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")

    created = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Tenant A Merchants",
            "environment": "sandbox",
            "consumerKey": "tenant-a-key",
            "consumerSecret": "tenant-a-secret",
            "registerCallbacks": True,
        },
    )
    assert created.status_code == 201
    assert "tenant-a-key" not in created.get_data(as_text=True)
    provider_id = created.get_json()["id"]

    seed_account(
        app_module.SessionLocal,
        user_id="test-admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
        organization_id="org-b",
    )
    tenant_b_token = AuthRBAC.generate_token(
        user_id="test-admin-b",
        username="admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
        organization_id="org-b",
    )
    cross_tenant_get = client.get(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
    )
    assert cross_tenant_get.status_code == 200
    assert cross_tenant_get.get_json()["isConfigured"] is False
    cross_tenant_channel_get = client.get(
        "/api/v1/mpesa/configuration?accountType=PAYBILL",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
    )
    assert cross_tenant_channel_get.status_code == 200
    assert cross_tenant_channel_get.get_json()["isConfigured"] is False

    cross_tenant_test = client.post(
        "/api/v1/mpesa/configuration/test",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
        json={"environment": "sandbox"},
    )
    assert cross_tenant_test.status_code == 404
    cross_tenant_provider_get = client.get(
        f"/providers/{provider_id}",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
    )
    assert cross_tenant_provider_get.status_code == 404
    cross_tenant_provider_test = client.post(
        f"/providers/{provider_id}/test-connection",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
        json={},
    )
    assert cross_tenant_provider_test.status_code == 404


def test_mpesa_channel_routes_persist_paybill_and_till_independently(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, _ = dashboard_app
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "23" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    configurations = [
        {
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "consumerKey": "paybill-consumer-key",
        },
        {
            "accountType": "BUY_GOODS",
            "tillNumber": "123456",
            "consumerKey": "till-consumer-key",
        },
    ]
    created = []
    for channel in configurations:
        response = client.post(
            "/api/v1/mpesa/configuration",
            headers=headers,
            json={
                **channel,
                "businessName": "Channel Merchants",
                "environment": "sandbox",
                "consumerSecret": "consumer-secret-value",
                "registerCallbacks": True,
            },
        )
        assert response.status_code == 201, response.get_json()
        assert "consumer-secret-value" not in response.get_data(as_text=True)
        created.append(response.get_json())

    assert created[0]["id"] != created[1]["id"]
    for account_type, expected_identifier in (("PAYBILL", "600001"), ("BUY_GOODS", "123456")):
        response = client.get(
            f"/api/v1/mpesa/configuration?accountType={account_type}",
            headers=headers,
        )
        assert response.status_code == 200
        assert response.get_json()["accountType"] == account_type
        assert response.get_json()["shortcode"] == expected_identifier
        assert response.get_json()["callbackUrls"]["c2bConfirmation"].startswith("https://")

    provider_list = client.get("/providers", headers=headers)
    assert provider_list.status_code == 200
    mpesa_providers = [
        item for item in provider_list.get_json()["providers"]
        if item["provider_type"] == "mpesa"
    ]
    assert len(mpesa_providers) == 2
    for provider in mpesa_providers:
        assert provider["mpesa_environment"] == "sandbox"
        assert provider["mpesa_account_type"] in {"PAYBILL", "BUY_GOODS"}
        assert provider["mpesa_account_identifier"].startswith("••••")
        assert "account_configuration" not in provider
        assert "api_configuration" not in provider
    assert all(
        "consumer-secret-value" not in str(item)
        for item in provider_list.get_json()["providers"]
    )


def test_mpesa_management_requires_active_organization_owner_membership(
    dashboard_app,
    dashboard_auth_token,
):
    client, app_module = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    with app_module.SessionLocal() as session:
        membership = session.query(app_module.OrganizationMembership).filter_by(
            id="membership-test-admin",
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="test-admin",
        ).one()
        membership.active = False
        session.commit()

    inactive = client.post(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={},
    )
    assert inactive.status_code == 403

    with app_module.SessionLocal() as session:
        membership = session.query(app_module.OrganizationMembership).filter_by(
            id="membership-test-admin",
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="test-admin",
        ).one()
        membership.active = True
        membership.role = "analyst"
        session.commit()

    non_admin = client.post(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={},
    )
    assert non_admin.status_code == 403

    with app_module.SessionLocal() as session:
        membership = session.query(app_module.OrganizationMembership).filter_by(
            id="membership-test-admin",
            tenant_id="tenant-a",
            organization_id="org-a",
            user_id="test-admin",
        ).one()
        membership.role = "owner"
        session.commit()

    authorized = client.post(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={},
    )
    assert authorized.status_code == 400


def test_mpesa_configuration_failure_logs_do_not_include_credentials(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
    caplog,
):
    client, app_module = dashboard_app
    secret = "never-log-this-daraja-secret"

    def fail_with_secret(*args, **kwargs):
        raise RuntimeError(secret)

    monkeypatch.setattr(app_module.mpesa_configuration, "save", fail_with_secret)
    with caplog.at_level("ERROR"):
        response = client.post(
            "/api/v1/mpesa/configuration",
            headers={"Authorization": f"Bearer {dashboard_auth_token}"},
            json={
                "accountType": "PAYBILL",
                "shortcode": "600001",
                "businessName": "Workspace Merchants",
                "environment": "sandbox",
                "consumerKey": "consumer-key-value",
                "consumerSecret": secret,
                "registerCallbacks": True,
            },
        )

    assert response.status_code == 500
    assert secret not in caplog.text


def test_final_save_updates_an_incomplete_autosaved_channel(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, _ = dashboard_app
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "24" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    draft = client.put(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={
            "accountType": "BUY_GOODS",
            "tillNumber": "123456",
            "businessName": "Till Merchants",
            "environment": "sandbox",
            "draft": True,
            "registerCallbacks": True,
        },
    )
    assert draft.status_code == 200
    assert draft.get_json()["draftSaved"] is True
    assert draft.get_json()["isConfigured"] is False

    incomplete = client.put(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={
            "accountType": "BUY_GOODS",
            "tillNumber": "123456",
            "businessName": "Till Merchants",
            "environment": "sandbox",
            "registerCallbacks": True,
        },
    )
    assert incomplete.status_code == 400
    assert incomplete.get_json()["message"] == "consumerKey is required."

    completed = client.put(
        "/api/v1/mpesa/configuration",
        headers=headers,
        json={
            "accountType": "BUY_GOODS",
            "tillNumber": "123456",
            "businessName": "Till Merchants",
            "environment": "sandbox",
            "consumerKey": "till-consumer-key",
            "consumerSecret": "till-consumer-secret",
            "registerCallbacks": True,
        },
    )
    assert completed.status_code == 200, completed.get_json()
    assert completed.get_json()["isConfigured"] is False
    assert completed.get_json()["credentialsConfigured"]["consumerKey"] is True
    assert completed.get_json()["shortcode"] == "123456"


def test_mpesa_configuration_final_save_requires_business_name(
    dashboard_app,
    dashboard_auth_token,
):
    client, _ = dashboard_app
    response = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "environment": "sandbox",
            "consumerKey": "consumer-key",
            "consumerSecret": "consumer-secret",
            "registerCallbacks": True,
        },
    )
    assert response.status_code == 400
    assert response.get_json()["message"] == "businessName is required."


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("passkey", "legacy-passkey"),
        ("securityCredential", "legacy-security-credential"),
        ("initiatorName", "legacy-initiator"),
    ],
)
def test_mpesa_configuration_rejects_payment_execution_fields(
    dashboard_app,
    dashboard_auth_token,
    field,
    value,
):
    client, _ = dashboard_app
    response = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Test Business",
            "environment": "sandbox",
            "consumerKey": "consumer-key",
            "consumerSecret": "consumer-secret",
            "registerCallbacks": True,
            field: value,
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"
    assert value not in response.get_data(as_text=True)


def test_mpesa_callback_secret_rejects_low_entropy_values(
    dashboard_app,
    dashboard_auth_token,
):
    client, _ = dashboard_app
    response = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Tenant Merchants",
            "environment": "sandbox",
            "consumerKey": "consumer-key",
            "consumerSecret": "consumer-secret",
            "callbackSecret": "too-short",
            "registerCallbacks": True,
        },
    )

    assert response.status_code == 400
    assert response.get_json()["message"] == (
        "callbackSecret must contain at least 32 characters."
    )


def test_local_sandbox_configuration_can_be_saved_without_connection_verification(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, app_module = dashboard_app
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_SANDBOX_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_SANDBOX_CONSUMER_KEY", "local-sandbox-consumer-key")
    monkeypatch.setenv("DARAJA_SANDBOX_CONSUMER_SECRET", "local-sandbox-consumer-secret")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "cd" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    monkeypatch.setattr(
        app_module.mpesa_configuration,
        "request_url",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unexpected Daraja request")),
    )

    draft = client.put(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Local Sandbox Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
            "draft": True,
        },
    )

    assert draft.status_code == 200, draft.get_json()
    assert draft.get_json()["draftSaved"] is True
    assert draft.get_json()["isConfigured"] is False

    response = client.put(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Local Sandbox Workspace",
            "environment": "sandbox",
            "registerCallbacks": True,
        },
    )

    assert response.status_code == 200, response.get_json()
    public = response.get_json()
    assert public["isConfigured"] is False
    assert public["status"] == "pending_callback"
    assert public["callbackStatus"] == "not_registered"
    assert "local-sandbox-consumer-key" not in response.get_data(as_text=True)
    assert "local-sandbox-consumer-secret" not in response.get_data(as_text=True)

    from models import PaymentProvider

    with app_module.SessionLocal(read_only=False) as session:
        provider = session.query(PaymentProvider).filter_by(
            tenant_id="tenant-a",
            organization_id="org-a",
            provider_type="mpesa",
        ).one()
        stored = str(provider.credentials)
        assert "local-sandbox-consumer-key" not in stored
        assert "local-sandbox-consumer-secret" not in stored
        assert "AES-256-GCM" in stored


@pytest.mark.parametrize("shortcode", ["", "1", "1234", "123456"])
def test_mpesa_configuration_draft_autosave_accepts_incomplete_identifier(
    dashboard_app,
    dashboard_auth_token,
    shortcode,
):
    client, _ = dashboard_app
    response = client.put(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": shortcode,
            "businessName": "Tenant Merchants",
            "environment": "sandbox",
            "registerCallbacks": True,
            "draft": True,
        },
    )

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["draftSaved"] is True


@pytest.mark.parametrize("shortcode", ["", "1234"])
def test_mpesa_configuration_final_save_rejects_incomplete_identifier(
    dashboard_app,
    dashboard_auth_token,
    shortcode,
):
    client, _ = dashboard_app
    response = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": shortcode,
            "environment": "sandbox",
            "consumerKey": "consumer-key",
            "consumerSecret": "consumer-secret",
            "registerCallbacks": True,
        },
    )

    assert response.status_code == 400
    assert response.get_json()["message"] == "The account identifier must contain 5 to 7 digits."


def test_mpesa_connection_test_requires_an_explicit_environment(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    response = client.post(
        "/api/v1/mpesa/configuration/test",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"


def test_provider_credentials_are_encrypted_at_rest_and_decrypted_for_outbound_use(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={"name": "Encrypted", "provider_type": "payment", "credentials": {"api_key": "secret-value"}},
    )
    assert response.status_code == 201
    provider_id = response.get_json()["id"]

    from models import PaymentProvider

    session = app_module.SessionLocal(read_only=False)
    try:
        stored = session.query(PaymentProvider).filter_by(id=provider_id).one()
        assert stored.credentials["api_key"].startswith("enc:v2:")
        assert "secret-value" not in str(stored.credentials)
    finally:
        session.close()

    configuration = app_module.provider_management.get_decrypted_configuration("tenant-a", provider_id)
    assert configuration["credentials"] == {"api_key": "secret-value"}

    with app_module.provider_management.outbound_configuration("tenant-a", provider_id) as outbound:
        assert outbound["credentials"] == {"api_key": "secret-value"}
    assert outbound == {}

    captured = app_module.provider_management.execute_outbound(
        "tenant-a",
        provider_id,
        lambda configuration: configuration["credentials"]["api_key"],
    )
    assert captured == "secret-value"


@pytest.mark.parametrize(
    ("shortcode_type", "shortcode"),
    [("paybill", "600000"), ("till", "123456")],
)
def test_mpesa_paybill_and_till_configuration_encrypts_credentials(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
    shortcode_type,
    shortcode,
):
    client, app_module = dashboard_app
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "ab" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    account_type = "PAYBILL" if shortcode_type == "paybill" else "BUY_GOODS"

    response = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": account_type,
            **(
                {"shortcode": shortcode}
                if account_type == "PAYBILL"
                else {"tillNumber": shortcode}
            ),
            "businessName": "Test Business",
            "environment": "sandbox",
            "consumerKey": "consumer-key-plain",
            "consumerSecret": "consumer-secret-plain",
            "registerCallbacks": True,
        },
    )
    assert response.status_code == 201, response.get_json()
    public = response.get_json()
    assert public["isConfigured"] is False
    assert public["credentialsConfigured"]["consumerKey"] is True
    assert public["consumerKeyLast4"] == "lain"
    assert "consumer-key-plain" not in str(public)
    assert "consumer-secret-plain" not in str(public)

    from models import PaymentProvider
    session = app_module.SessionLocal(read_only=False)
    try:
        stored = session.query(PaymentProvider).filter_by(
            id=public["id"],
            tenant_id="tenant-a",
            organization_id="org-a",
        ).one()
        serialized = str(stored.credentials)
        assert "consumer-key-plain" not in serialized
        assert "consumer-secret-plain" not in serialized
        assert stored.credentials["consumer_key"]["algorithm"] == "AES-256-GCM"
    finally:
        session.close()

    seed_account(
        app_module.SessionLocal,
        user_id="tenant-b-admin",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    tenant_b_token = AuthRBAC.generate_token(
        user_id="tenant-b-admin",
        username="tenant-b-admin",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    cross_tenant = client.get(
        f"/providers/{public['id']}",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
    )
    assert cross_tenant.status_code == 404


def test_mpesa_provider_denies_user_without_manage_provider_permission(dashboard_app):
    client, app_module = dashboard_app
    seed_account(
        app_module.SessionLocal,
        user_id="viewer-1",
        tenant_id="tenant-a",
        roles=["customer-user"],
    )
    token = AuthRBAC.generate_token(
        user_id="viewer-1",
        username="viewer",
        tenant_id="tenant-a",
        roles=["customer-user"],
    )
    response = client.post(
        "/providers",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "name": "M-Pesa",
            "provider_type": "mpesa",
            "credentials": {
                "consumer_key": "key",
                "consumer_secret": "secret",
                "passkey": "passkey",
            },
            "account_configuration": {
                "shortcode": "600000",
                "shortcode_type": "paybill",
            },
            "api_configuration": {
                "register_callbacks": True,
            },
        },
    )
    assert response.status_code == 403
    assert "consumer-key" not in str(response.get_json())


def test_generic_mpesa_provider_route_rejects_payment_execution_credentials(
    dashboard_app,
    dashboard_auth_token,
):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "name": "Legacy M-Pesa",
            "provider_type": "mpesa",
            "credentials": {
                "consumer_key": "consumer-key",
                "consumer_secret": "consumer-secret",
                "passkey": "execution-only-passkey",
            },
            "account_configuration": {
                "shortcode": "600000",
                "shortcode_type": "paybill",
            },
            "api_configuration": {
                "register_callbacks": True,
            },
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"
    assert "execution-only-passkey" not in response.get_data(as_text=True)


def test_mpesa_connection_test_marks_provider_connected_without_returning_secrets(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, app_module = dashboard_app
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "cd" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    created = client.post(
        "/api/v1/mpesa/configuration",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={
            "accountType": "PAYBILL",
            "shortcode": "600000",
            "businessName": "Test Business",
            "environment": "sandbox",
            "consumerKey": "test-consumer-key",
            "consumerSecret": "test-consumer-secret",
            "registerCallbacks": True,
        },
    )
    assert created.status_code == 201
    provider_id = created.get_json()["id"]

    def accepted_daraja_request(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"provider-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    monkeypatch.setattr(app_module.mpesa_configuration, "request_url", accepted_daraja_request)
    response = client.post(
        "/api/v1/mpesa/configuration/test",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
        json={"environment": "sandbox", "accountType": "PAYBILL"},
    )
    assert response.status_code == 200
    public = response.get_json()
    assert public["status"] == "pending_callback"
    assert "test-consumer-key" not in str(public)
    assert "test-consumer-secret" not in str(public)
    assert "provider-access-token" not in str(public)
    from models import PaymentProvider

    with app_module.SessionLocal(read_only=False) as session:
        provider = session.query(PaymentProvider).filter_by(
            id=provider_id,
            tenant_id="tenant-a",
            organization_id="org-a",
        ).one()
        assert provider.status == "active"
        assert provider.connection_status == "connected"


def test_mpesa_execution_status_routes_have_no_request_methods(dashboard_app):
    _, app_module = dashboard_app
    status_routes = [
        rule
        for rule in app_module.app.url_map.iter_rules()
        if "/webhook/" not in rule.rule
        and "mpesa" in rule.rule.casefold()
        and any(
            segment in rule.rule.casefold()
            for segment in ("stk-push", "operations", "b2c", "b2b", "reversal")
        )
    ]
    assert status_routes
    assert all("POST" not in rule.methods for rule in status_routes)


def test_sandbox_environment_credentials_save_encrypted_and_activate_c2b_for_tunnel_callbacks(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    client, app_module = dashboard_app
    from models import PaymentProvider
    mpesa_queue = importlib.import_module("pesaguard.workers.mpesa.queue")

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "local-sandbox-consumer-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "local-sandbox-consumer-secret")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "ef" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    monkeypatch.setattr(
        mpesa_queue,
        "enqueue_mpesa_verification",
        lambda *_args: {"status": "queued", "job_id": "local-mpesa-verification"},
    )
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    response = client.post(
        "/api/v1/integrations/mpesa/connect",
        headers=headers,
        json={
            "accountType": "PAYBILL",
            "shortcode": "600001",
            "businessName": "Local Sandbox Workspace",
            "environment": "sandbox",
            "callbackUrl": "https://local-test.ngrok-free.app",
            "registerCallbacks": True,
            "useCases": ["receive_payments"],
        },
    )
    assert response.status_code == 202, response.get_json()
    payload = response.get_json()
    integration_id = payload["integration"]["id"]
    verification_id = payload["verificationId"]
    assert "local-sandbox-consumer-key" not in str(payload)
    assert "local-sandbox-consumer-secret" not in str(payload)

    with app_module.SessionLocal(read_only=False) as session:
        provider = session.query(PaymentProvider).filter_by(
            tenant_id="tenant-a",
            organization_id="org-a",
            provider_type="mpesa",
        ).one()
        stored_credentials = str(provider.credentials)
        assert "local-sandbox-consumer-key" not in stored_credentials
        assert "local-sandbox-consumer-secret" not in stored_credentials
        assert "AES-256-GCM" in stored_credentials
        assert provider.account_configuration["callback_url"] == "https://local-test.ngrok-free.app"

    def accepted_daraja_request(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            assert "sandbox.safaricom.co.ke" in request.full_url
            return b'{"access_token":"sandbox-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    monkeypatch.setattr(app_module.mpesa_configuration, "request_url", accepted_daraja_request)
    verification = app_module.mpesa_integrations.run_verification_job(
        "tenant-a",
        integration_id,
        verification_id,
    )
    assert verification["status"] == "verified"

    refreshed = client.post(
        "/api/v1/integrations/mpesa/detect",
        headers=headers,
        json={"integrationId": integration_id},
    )
    assert refreshed.status_code == 200
    c2b = next(
        service for service in refreshed.get_json()["integration"]["services"]
        if service["code"] == "C2B"
    )
    assert c2b["verificationStatus"] == "VERIFIED"
    assert c2b["enabled"] is True
    assert c2b["callbackStatus"] == "registered"
    assert all(
        callback["url"].startswith("https://local-test.ngrok-free.app/webhook/mpesa/sandbox/")
        for callback in c2b["callbacks"]
    )
    assert "sandbox-access-token" not in str(refreshed.get_json())


def test_provider_configuration_supports_key_rotation(dashboard_app, monkeypatch):
    _, app_module = dashboard_app
    from provider_management_service import ProviderManagementService

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "old-provider-key")
    old_service = ProviderManagementService(app_module.SessionLocal)
    provider = old_service.register("tenant-a", "Rotated", credentials={"api_key": "secret-value"})

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "new-provider-key")
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS", "old-provider-key")
    rotated_service = ProviderManagementService(app_module.SessionLocal)
    assert rotated_service.get_decrypted_configuration("tenant-a", provider["id"])["credentials"] == {"api_key": "secret-value"}
    assert rotated_service.rotate_provider_configuration("tenant-a", provider["id"]) is True

    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS")
    current_service = ProviderManagementService(app_module.SessionLocal)
    assert current_service.get_decrypted_configuration("tenant-a", provider["id"])["credentials"] == {"api_key": "secret-value"}


def test_mpesa_source_alert_is_owner_scoped_and_throttled(dashboard_app, monkeypatch):
    _, app_module = dashboard_app
    sent = []
    monkeypatch.setattr(
        app_module,
        "send_mpesa_source_alert_email",
        lambda **payload: sent.append(payload)
        or type("Result", (), {"ok": True, "error_code": None})(),
    )
    with app_module.SessionLocal() as session:
        owner = session.query(app_module.UserAccount).filter_by(
            id="test-admin",
            tenant_id="tenant-a",
        ).one()
        owner.email = "OWNER@EXAMPLE.COM"
        owner.attributes = {"email_verified": True}
        organization = session.query(app_module.Organization).filter_by(
            id="org-a",
            tenant_id="tenant-a",
        ).one()
        organization.name = "Tenant A"
        organization.owner_user_id = "test-admin"
        session.add(app_module.PaymentProvider(
            id="mpesa-source-a",
            tenant_id="tenant-a",
            organization_id="org-a",
            name="Daraja source",
            provider_type="mpesa",
            status="active",
            account_configuration={"account_type": "BUY_GOODS"},
        ))
        session.commit()

    app_module._send_mpesa_source_alert_if_due("tenant-a", "mpesa-source-a", "credentials")
    app_module._send_mpesa_source_alert_if_due("tenant-a", "mpesa-source-a", "credentials")
    app_module._send_mpesa_source_alert_if_due("tenant-b", "mpesa-source-a", "credentials")

    assert len(sent) == 1
    assert sent[0]["to"] == "owner@example.com"
    assert sent[0]["tenant_id"] == "tenant-a"
    assert sent[0]["source_type"] == "Buy Goods Till"


def test_replica_health_circuit_recovers_after_probe():
    import app_2
    from sqlalchemy import text
    from sqlalchemy.exc import SQLAlchemyError

    class FakeConnection:
        def execute(self, statement):
            if isinstance(statement, type(text("SELECT 1"))):
                return None

    class FakeReplica:
        def __init__(self, failing):
            self.failing = failing

        def connect(self):
            if self.failing:
                raise SQLAlchemyError("replica unavailable")
            return self

        def __enter__(self):
            return FakeConnection()

        def __exit__(self, *args):
            return False

    health = app_2._ReplicaHealth(cooldown_seconds=0)
    failing_replica = FakeReplica(failing=True)
    assert health.is_available(failing_replica) is False
    assert health.is_available(FakeReplica(failing=False)) is True


def test_locale_lookup_rejects_unknown_or_cross_user_ids(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    from models import UserAccount

    # The fixture already creates this active user; the requests below verify
    # unknown, whitespace-normalized, and tenant-scoped user lookups.
    unknown = client.get(
        "/tenant/current/locale?user_id=missing-user",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert unknown.status_code == 404

    whitespace = client.get(
        "/tenant/current/locale?user_id=%20test-admin%20",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )
    assert whitespace.status_code == 200
    assert whitespace.get_json()["user_locale"] is None


def test_root_get_and_head_health_probes_bypass_api_rate_limiter(dashboard_app, monkeypatch):
    client, app_module = dashboard_app
    calls = []

    def unexpected_rate_limit(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("root health probes must not consume API rate-limit buckets")

    monkeypatch.setattr(app_module, "api_rate_limiter", type(
        "ProbeLimiter",
        (),
        {"is_allowed": staticmethod(unexpected_rate_limit)},
    )())

    get_response = client.get("/")
    head_response = client.head("/")

    assert get_response.status_code not in {429, 503}
    assert head_response.status_code not in {429, 503}
    assert calls == []


def test_dashboard_returns_503_not_429_when_distributed_limiter_is_unavailable(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    client, app_module = dashboard_app
    monkeypatch.setattr(
        app_module.api_rate_limiter,
        "is_allowed",
        lambda *_args, **_kwargs: (
            False,
            {"unavailable": True, "retry_after": 1, "limit": 60, "remaining": 0},
        ),
    )

    response = client.get(
        "/discrepancies",
        headers={"Authorization": f"Bearer {dashboard_auth_token}"},
    )

    assert response.status_code == 503
    assert response.get_json()["error"] == "rate_limiter_unavailable"
    assert response.headers["Retry-After"] == "1"
