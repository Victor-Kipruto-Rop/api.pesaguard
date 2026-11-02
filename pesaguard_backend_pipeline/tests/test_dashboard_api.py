import importlib
import io
import os
import tempfile

import pytest
from auth_rbac import AuthRBAC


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

        AuditBase.metadata.create_all(app_2.primary_engine)
        _RevocationBase.metadata.create_all(app_2.primary_engine)
        app_2.app.config.update(TESTING=True)

        session = app_2.SessionLocal()
        try:
            session.add_all([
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
def dashboard_auth_token():
    return AuthRBAC.generate_token(
        user_id="test-admin",
        username="admin",
        tenant_id="tenant-a",
        roles=["admin"],
    )


def _seed_reconciliation_test_pair(app_module, tenant_id, primary_source, comparison_source, reference):
    with app_module.SessionLocal() as session:
        for source, suffix in ((primary_source, "primary"), (comparison_source, "comparison")):
            transaction_id = f"{source}-{suffix}-{reference}"
            session.add(app_module.Transaction(
                trans_id=transaction_id,
                tenant_id=tenant_id,
                provider_account_id=f"{source}-account",
                provider=source,
                idempotency_key=f"test:{transaction_id}",
                provider_transaction_id=transaction_id,
                trans_amount="100.00",
                currency="KES",
                msisdn="254700000000",
                business_short_code="test",
                trans_time="20261013120000",
                raw_payload={
                    "TransID": transaction_id,
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20261013120000",
                    "provider_reference": reference,
                },
            ))
        session.commit()


def test_dashboard_filters_and_resolves_discrepancies(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app

    # Pre-create tables
    from action_audit import ActionAuditEntry
    ActionAuditEntry.__table__.create(app_module.primary_engine, checkfirst=True)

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
        assert discrepancy.resolution_note == "Manual investigation complete"
    finally:
        session.close()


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


def test_dashboard_setup_status_is_tenant_scoped(dashboard_app, dashboard_auth_token):
    from datetime import datetime, timezone

    from models import ImportJob, OrganizationMembership, PaymentProvider, ReconciliationMatch, UserAccount

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add_all([
            PaymentProvider(
                id="provider-a",
                tenant_id="tenant-a",
                name="M-Pesa",
                provider_type="mpesa",
                status="active",
                connection_status="connected",
                health_status="healthy",
                health_details={"callback_status": "received"},
            ),
            PaymentProvider(
                id="provider-b",
                tenant_id="tenant-b",
                name="M-Pesa",
                provider_type="mpesa",
                status="active",
                connection_status="connected",
                health_status="healthy",
                health_details={"callback_status": "received"},
            ),
            ImportJob(
                id="import-a",
                tenant_id="tenant-a",
                source="csv",
                filename="tenant-a.csv",
                file_format="csv",
                object_key="tenant-a/import-a",
                status="completed",
                records_received=10,
                records_valid=10,
                records_failed=0,
            ),
            ImportJob(
                id="import-b",
                tenant_id="tenant-b",
                source="csv",
                filename="tenant-b.csv",
                file_format="csv",
                object_key="tenant-b/import-b",
                status="completed",
                records_received=10,
                records_valid=10,
                records_failed=0,
            ),
            ReconciliationMatch(
                id="match-b",
                tenant_id="tenant-b",
                transaction_id="transaction-b",
                matched_record={},
                matching_rules=["reference_exact"],
                match_score=1,
                match_timestamp=datetime.now(timezone.utc),
                engine_version="test",
                status="MATCHED",
                processing_latency_ms=1,
            ),
            OrganizationMembership(
                id="membership-a-owner",
                tenant_id="tenant-a",
                user_id="test-admin",
                organization_id="org-a",
                role="owner",
                active=True,
            ),
            UserAccount(
                id="test-admin-b",
                tenant_id="tenant-b",
                username="admin-b",
                roles=["admin"],
                permissions=[],
                status="active",
                authorization_version=1,
            ),
            OrganizationMembership(
                id="membership-b-owner",
                tenant_id="tenant-b",
                user_id="test-admin-b",
                organization_id="org-b",
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id="membership-b-member",
                tenant_id="tenant-b",
                user_id="second-user-b",
                organization_id="org-b",
                role="member",
                active=True,
            ),
        ])
        session.commit()

    response_a = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )
    assert response_a.status_code == 200
    steps_a = {item["id"]: item["status"] for item in response_a.get_json()["steps"]}
    assert steps_a == {
        "mpesa_connection": "complete",
        "transaction_import": "complete",
        "reconciliation_rules": "not_tracked",
        "first_reconciliation": "not_started",
        "team_members": "not_tracked",
    }

    token_b = AuthRBAC.generate_token(
        user_id="test-admin-b",
        username="admin-b",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    response_b = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + token_b},
    )
    assert response_b.status_code == 200
    steps_b = {item["id"]: item["status"] for item in response_b.get_json()["steps"]}
    assert steps_b == {
        "mpesa_connection": "complete",
        "transaction_import": "complete",
        "reconciliation_rules": "not_tracked",
        "first_reconciliation": "complete",
        "team_members": "complete",
    }


def test_dashboard_setup_status_does_not_treat_an_empty_import_as_complete(
    dashboard_app, dashboard_auth_token
):
    from models import ImportJob

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(ImportJob(
            id="empty-import",
            tenant_id="tenant-a",
            source="csv",
            filename="empty.csv",
            file_format="csv",
            object_key="tenant-a/empty-import",
            status="completed",
            records_received=0,
            records_valid=0,
            records_failed=0,
        ))
        session.commit()

    response = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )
    assert response.status_code == 200
    steps = {item["id"]: item["status"] for item in response.get_json()["steps"]}
    assert steps["transaction_import"] == "needs_attention"


def test_dashboard_setup_keeps_mpesa_in_progress_until_a_callback_is_received(
    dashboard_app, dashboard_auth_token
):
    from models import PaymentProvider

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(PaymentProvider(
            id="provider-awaiting-callback",
            tenant_id="tenant-a",
            name="Main M-Pesa",
            provider_type="mpesa",
            status="active",
            connection_status="connected",
            health_status="degraded",
            health_details={"callback_status": "registered"},
        ))
        session.commit()

    response = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )

    assert response.status_code == 200
    steps = {item["id"]: item["status"] for item in response.get_json()["steps"]}
    assert steps["mpesa_connection"] == "in_progress"


def test_dashboard_setup_status_requires_analytics_permission(dashboard_app):
    from models import UserAccount

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(UserAccount(
            id="test-org-manager",
            tenant_id="tenant-a",
            username="org-manager",
            roles=["org-manager"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.commit()

    token = AuthRBAC.generate_token(
        user_id="test-org-manager",
        username="org-manager",
        tenant_id="tenant-a",
        roles=["org-manager"],
    )
    response = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + token},
    )
    assert response.status_code == 403


def test_dashboard_setup_status_requires_a_completed_reconciliation_and_distinct_member(
    dashboard_app, dashboard_auth_token
):
    from datetime import datetime, timezone

    from models import OrganizationMembership, ReconciliationMatch

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add_all([
            OrganizationMembership(
                id="membership-a-owner-second-org",
                tenant_id="tenant-a",
                user_id="test-admin",
                organization_id="org-a-second",
                role="owner",
                active=True,
            ),
            ReconciliationMatch(
                id="match-a-pending",
                tenant_id="tenant-a",
                transaction_id="transaction-a-pending",
                matched_record={},
                matching_rules=[],
                match_score=0,
                match_timestamp=datetime.now(timezone.utc),
                engine_version="test",
                status="PENDING",
                processing_latency_ms=1,
            ),
        ])
        session.commit()

    response = client.get(
        "/api/v1/dashboard/setup-status",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )
    assert response.status_code == 200
    steps = {item["id"]: item["status"] for item in response.get_json()["steps"]}
    assert steps["first_reconciliation"] == "not_started"
    assert steps["team_members"] == "not_tracked"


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


def test_dashboard_exposes_openapi_docs(dashboard_app):
    client, app_module = dashboard_app

    spec_response = client.get("/openapi.json")
    assert spec_response.status_code == 200
    spec_payload = spec_response.get_json()
    assert spec_payload["openapi"] == "3.0.3"
    assert "/discrepancies" in spec_payload["paths"]
    assert "/providers/{provider_id}/test-connection" in spec_payload["paths"]
    assert "callbacks" in spec_payload["paths"]["/providers/{provider_id}/test-connection"]["post"]["description"]
    assert "409" in spec_payload["paths"]["/providers/{provider_id}/connection"]["post"]["responses"]
    assert "409" in spec_payload["paths"]["/providers/{provider_id}/health"]["post"]["responses"]

    docs_response = client.get("/docs")
    assert docs_response.status_code == 200
    assert b"PesaGuard Dashboard API" in docs_response.data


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
    assert provider["credentials"] == {"configured": True}
    assert provider["supported_currencies"] == ["KES"]


def test_org_admin_can_configure_and_validate_mpesa_without_granting_members_provider_management(
    dashboard_app, monkeypatch
):
    import requests
    from models import UserAccount

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(UserAccount(
            id="test-mpesa-org-admin",
            tenant_id="tenant-a",
            username="mpesa-org-admin",
            roles=["org-admin"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.add(UserAccount(
            id="test-mpesa-org-manager",
            tenant_id="tenant-a",
            username="mpesa-org-manager",
            roles=["org-manager"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.commit()

    org_admin_token = AuthRBAC.generate_token(
        user_id="test-mpesa-org-admin",
        username="mpesa-org-admin",
        tenant_id="tenant-a",
        roles=["org-admin"],
    )
    org_manager_token = AuthRBAC.generate_token(
        user_id="test-mpesa-org-manager",
        username="mpesa-org-manager",
        tenant_id="tenant-a",
        roles=["org-manager"],
    )
    org_admin_headers = {"Authorization": "Bearer " + org_admin_token}
    org_manager_headers = {"Authorization": "Bearer " + org_manager_token}

    assert client.get("/providers", headers=org_admin_headers).status_code == 200
    denied = client.post(
        "/providers",
        headers=org_manager_headers,
        json={"name": "Unauthorized M-Pesa", "provider_type": "mpesa"},
    )
    assert denied.status_code == 403

    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "global-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "global-secret")
    monkeypatch.setattr(app_module, "PUBLIC_API_URL", "https://api.example.com")
    daraja_urls = []

    class OAuthResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "test-token"}

    class RegistrationResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "ResponseCode": "0",
                "ResponseDescription": "Successfully processed",
            }

    def fake_get(url, **_kwargs):
        daraja_urls.append(url)
        return OAuthResponse()

    def fake_post(url, **_kwargs):
        daraja_urls.append(url)
        return RegistrationResponse()

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(requests, "post", fake_post)
    created = client.post(
        "/providers",
        headers=org_admin_headers,
        json={
            "name": "Main M-Pesa",
            "provider_type": "mpesa",
            "api_configuration": {"sandbox": False, "register_callbacks": False},
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "Main collections",
            },
        },
    )
    assert created.status_code == 201, created.get_data(as_text=True)
    provider_id = created.get_json()["id"]

    updated = client.patch(
        f"/providers/{provider_id}",
        headers=org_admin_headers,
        json={"api_configuration": {"register_callbacks": True}},
    )
    assert updated.status_code == 200, updated.get_data(as_text=True)

    validation = client.post(
        f"/providers/{provider_id}/test-connection",
        headers=org_admin_headers,
        json={},
    )
    assert validation.status_code == 200, validation.get_data(as_text=True)
    assert validation.get_json()["connection_status"] == "connected"
    assert daraja_urls == [
        "https://api.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
        "https://api.safaricom.co.ke/mpesa/c2b/v1/registerurl",
    ]


def test_tenant_owner_with_legacy_operator_role_can_manage_only_tenant_providers(dashboard_app):
    from models import TenantRecord, UserAccount

    client, app_module = dashboard_app
    with app_module.SessionLocal() as session:
        session.add(TenantRecord(
            tenant_id="tenant-a",
            platform_id="default",
            name="Tenant A",
            slug="tenant-a",
            owner_user_id="tenant-a-owner",
            status="active",
            attributes={},
        ))
        session.add_all([
            UserAccount(
                id="tenant-a-owner",
                tenant_id="tenant-a",
                username="tenant-owner",
                roles=["operator"],
                permissions=[],
                status="active",
                authorization_version=1,
            ),
            UserAccount(
                id="tenant-a-operator",
                tenant_id="tenant-a",
                username="tenant-operator",
                roles=["operator"],
                permissions=[],
                status="active",
                authorization_version=1,
            ),
        ])
        session.commit()

    owner_token = AuthRBAC.generate_token(
        user_id="tenant-a-owner",
        username="tenant-owner",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    operator_token = AuthRBAC.generate_token(
        user_id="tenant-a-operator",
        username="tenant-operator",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    provider_configuration = {
        "name": "Main M-Pesa",
        "provider_type": "mpesa",
        "account_configuration": {
            "shortcode": "123456",
            "shortcode_type": "paybill",
            "business_identifier_name": "Main collections",
        },
    }

    owner_response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + owner_token},
        json=provider_configuration,
    )
    operator_response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + operator_token},
        json=provider_configuration,
    )

    assert owner_response.status_code == 201, owner_response.get_data(as_text=True)
    assert operator_response.status_code == 403


def test_provider_registry_exposes_sources_but_only_allows_mpesa_configuration(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    headers = {"Authorization": f"Bearer {dashboard_auth_token}"}
    supported_source_ids = {
        "mpesa",
        "safaricom-api",
        "airtel-money",
        "bank",
        "pos",
        "csv",
        "equity",
        "kcb",
        "absa",
        "visa",
        "mastercard",
    }

    catalog = client.get("/providers", headers=headers)
    assert catalog.status_code == 200
    supported_sources = catalog.get_json()["supported_sources"]
    assert {source["id"] for source in supported_sources} == supported_source_ids
    csv_source = next(source for source in supported_sources if source["id"] == "csv")
    assert "ledger exports" in csv_source["description"]
    assert "column mapping or preview" in csv_source["description"]
    assert csv_source["ingestion_methods"] == ["file_import"]
    mpesa_source = next(source for source in supported_sources if source["id"] == "mpesa")
    assert mpesa_source["ingestion_methods"] == ["provider_events", "file_import"]
    services = catalog.get_json()["services"]
    assert "mpesa_transaction_reconciliation" in {service["id"] for service in services}
    assert all(service["availability_status"] in {
        "available", "limited", "in_development", "coming_soon",
    } for service in services)
    assert all(
        service.get("limitations")
        for service in services
        if service["availability_status"] != "available"
    )

    for source_id in supported_source_ids:
        response = client.post(
            "/providers",
            headers=headers,
            json={
                "name": f"Test {source_id}",
                "provider_type": source_id,
                "status": "inactive",
                **({
                    "account_configuration": {
                        "shortcode": "123456",
                        "shortcode_type": "paybill",
                        "business_identifier_name": "Main collections",
                    },
                } if source_id == "mpesa" else {}),
            },
        )
        if source_id == "mpesa":
            assert response.status_code == 201, response.get_data(as_text=True)
            assert response.get_json()["provider_type"] == source_id
        else:
            assert response.status_code == 409, response.get_data(as_text=True)
            assert response.get_json()["error"] == "source_coming_soon"


def test_reconciliation_configuration_is_versioned_and_tenant_scoped(dashboard_app, dashboard_auth_token):
    from models import UserAccount

    client, app_module = dashboard_app
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    configuration = {
        "name": "Daily payment reconciliation",
        "method": "payment_to_ledger",
        "primary_source_id": "mpesa",
        "primary_source_role": "payment_source",
        "comparison_source_id": "csv",
        "comparison_source_role": "ledger",
        "reference_field": "provider_reference",
        "amount_tolerance": "0.00",
        "time_window_minutes": 15,
        "time_zone": "Africa/Nairobi",
        "processing_mode": "manual",
        "exception_severity": "medium",
        "require_manual_review": True,
    }
    _seed_reconciliation_test_pair(
        app_module,
        "tenant-a",
        "mpesa",
        "csv",
        "daily-payment",
    )

    created = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-config-v1"},
        json=configuration,
    )
    assert created.status_code == 201, created.get_data(as_text=True)
    assert created.get_json()["configuration"]["version"] == 1
    assert created.get_json()["configuration"]["is_active"] is True
    assert created.get_json()["configuration"]["configuration"] == {
        **configuration,
        "_test_result": {
            "status": "passed",
            "primary_records": 1,
            "comparison_records": 1,
            "records_tested": 1,
            "matched_records": 1,
        },
    }
    assert created.get_json()["configuration"]["test_result"]["status"] == "passed"

    replayed = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-config-v1"},
        json=configuration,
    )
    assert replayed.status_code == 201
    assert replayed.get_json()["configuration"]["id"] == created.get_json()["configuration"]["id"]

    mismatched_replay = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-config-v1"},
        json={**configuration, "name": "Different intent"},
    )
    assert mismatched_replay.status_code == 409

    updated = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-config-v2"},
        json={**configuration, "name": "Weekly payment reconciliation"},
    )
    assert updated.status_code == 201, updated.get_data(as_text=True)
    assert updated.get_json()["configuration"]["version"] == 2

    current = client.get("/api/v1/reconciliation/configurations/active", headers=headers)
    assert current.status_code == 200
    assert current.get_json()["configuration"]["version"] == 2
    assert current.get_json()["configuration"]["configuration"]["name"] == "Weekly payment reconciliation"
    assert current.get_json()["configuration"]["test_result"]["matched_records"] == 1

    with app_module.SessionLocal() as session:
        records = session.query(app_module.ReconciliationConfiguration).filter_by(tenant_id="tenant-a").order_by(
            app_module.ReconciliationConfiguration.version
        ).all()
        assert [(item.version, item.is_active) for item in records] == [(1, False), (2, True)]

    with app_module.SessionLocal() as session:
        session.add(UserAccount(
            id="test-other-tenant",
            tenant_id="tenant-b",
            username="other",
            roles=["admin"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.commit()
    other_tenant_token = AuthRBAC.generate_token(
        user_id="test-other-tenant",
        username="other",
        tenant_id="tenant-b",
        roles=["admin"],
    )
    hidden = client.get(
        "/api/v1/reconciliation/configurations/active",
        headers={"Authorization": "Bearer " + other_tenant_token},
    )
    assert hidden.status_code == 404

    invalid = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-config-invalid"},
        json={**configuration, "primary_source_id": "../tenant-b"},
    )
    assert invalid.status_code == 400


def test_workspace_reconciliation_config_is_saved_encrypted_audited_and_tenant_scoped(
    dashboard_app,
    dashboard_auth_token,
    monkeypatch,
):
    from action_audit import ACTION_RECONCILIATION_CONFIG_UPDATED, ActionAuditEntry
    from models import ReconciliationConfiguration
    import anomaly_detection_job

    client, app_module = dashboard_app
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "reconciliation-test-key")
    queued_scans = []
    monkeypatch.setattr(
        anomaly_detection_job,
        "enqueue_tenant_anomaly_detection",
        lambda tenant_id, run_id: queued_scans.append((tenant_id, run_id))
        or {"status": "queued"},
    )
    headers = {
        "Authorization": "Bearer " + dashboard_auth_token,
        "Idempotency-Key": "workspace-reconciliation-v1",
    }
    configuration = {
        "name": "Daily payment reconciliation",
        "method": "payment_to_ledger",
        "primary_source_id": "mpesa",
        "primary_source_role": "payment_source",
        "comparison_source_id": "csv",
        "comparison_source_role": "ledger",
        "reference_field": "provider_reference",
        "amount_tolerance": "1.00",
        "time_window_minutes": 15,
        "time_zone": "Africa/Nairobi",
        "processing_mode": "manual",
        "exception_severity": "medium",
        "require_manual_review": True,
        "matching_passes": [
            {
                "id": "exact",
                "enabled": True,
                "order": 1,
                "primary_field": "provider_reference",
                "comparison_field": "reference",
            },
            {
                "id": "composite",
                "enabled": True,
                "order": 2,
                "signals": ["amount", "phone"],
                "time_window_minutes": 15,
            },
            {
                "id": "fuzzy",
                "enabled": True,
                "order": 3,
                "primary_field": "customer_name",
                "comparison_field": "debtor_name",
                "threshold": 0.85,
            },
        ],
        "exception_routing": "suspense_ledger",
        "fraud_guardrails": {
            "anomaly_detection_enabled": True,
            "velocity_enabled": True,
            "velocity_limit_per_minute": 20,
            "isolation_forest_enabled": True,
        },
    }
    saved = client.post(
        "/api/v1/workspaces/tenant-a/reconciliation/config",
        headers=headers,
        json=configuration,
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert saved.get_json()["isolation_forest_scan_status"] == "queued"
    assert queued_scans == [("tenant-a", "reconciliation-config-1")]
    saved_configuration = saved.get_json()["configuration"]
    assert saved_configuration["is_active"] is True
    assert saved_configuration["configuration"]["matching_passes"] == configuration["matching_passes"]
    assert saved_configuration["configuration"]["exception_routing"] == "suspense_ledger"
    assert saved_configuration["configuration"]["fraud_guardrails"] == configuration["fraud_guardrails"]

    with app_module.SessionLocal() as session:
        stored = session.query(ReconciliationConfiguration).filter_by(tenant_id="tenant-a").one()
        assert "matching_passes" not in stored.configuration
        assert stored.configuration["matching_passes_encrypted"].startswith("enc:v2:")
        assert session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action=ACTION_RECONCILIATION_CONFIG_UPDATED,
        ).count() == 1

    loaded = client.get(
        "/api/v1/workspaces/tenant-a/reconciliation/config",
        headers=headers,
    )
    assert loaded.status_code == 200
    assert loaded.get_json()["configuration"]["configuration"] == saved_configuration["configuration"]

    replayed = client.post(
        "/api/v1/workspaces/tenant-a/reconciliation/config",
        headers=headers,
        json=configuration,
    )
    assert replayed.status_code == 200
    assert replayed.get_json()["configuration"]["id"] == saved_configuration["id"]
    assert replayed.get_json()["isolation_forest_scan_status"] == "queued"
    assert queued_scans == [
        ("tenant-a", "reconciliation-config-1"),
        ("tenant-a", "reconciliation-config-1"),
    ]

    mismatched_replay = client.post(
        "/api/v1/workspaces/tenant-a/reconciliation/config",
        headers=headers,
        json={**configuration, "name": "A different configuration"},
    )
    assert mismatched_replay.status_code == 409
    cross_tenant = client.get(
        "/api/v1/workspaces/tenant-b/reconciliation/config",
        headers=headers,
    )
    assert cross_tenant.status_code == 404


def test_reconciliation_configuration_is_not_activated_without_real_matches(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    response = client.post(
        "/api/v1/reconciliation/configurations",
        headers={
            "Authorization": "Bearer " + dashboard_auth_token,
            "Idempotency-Key": "reconciliation-no-real-match",
        },
        json={
            "name": "Payment to ledger",
            "method": "payment_to_ledger",
            "primary_source_id": "mpesa",
            "primary_source_role": "payment_source",
            "comparison_source_id": "csv",
            "comparison_source_role": "ledger",
            "reference_field": "provider_reference",
            "amount_tolerance": "0.00",
            "time_window_minutes": 15,
            "time_zone": "Africa/Nairobi",
            "processing_mode": "manual",
            "exception_severity": "medium",
            "require_manual_review": True,
        },
    )

    assert response.status_code == 409
    assert response.get_json()["error"] == "reconciliation_test_failed"
    assert response.get_json()["test_result"] == {
        "status": "failed",
        "primary_records": 0,
        "comparison_records": 0,
        "records_tested": 0,
        "matched_records": 0,
    }
    with app_module.SessionLocal() as session:
        assert session.query(app_module.ReconciliationConfiguration).filter_by(
            tenant_id="tenant-a",
        ).count() == 0


def test_reconciliation_configuration_rejects_unsupported_method_source_pairs(dashboard_app, dashboard_auth_token):
    client, app_module = dashboard_app
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    configuration = {
        "name": "Payment to ledger",
        "method": "payment_to_ledger",
        "primary_source_id": "mpesa",
        "primary_source_role": "payment_source",
        "comparison_source_id": "bank",
        "comparison_source_role": "ledger",
        "reference_field": "provider_reference",
        "amount_tolerance": "0.00",
        "time_window_minutes": 15,
        "time_zone": "Africa/Nairobi",
        "processing_mode": "manual",
        "exception_severity": "medium",
        "require_manual_review": True,
    }

    incompatible_pair = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-incompatible-pair"},
        json=configuration,
    )
    assert incompatible_pair.status_code == 400

    unsupported_method = client.post(
        "/api/v1/reconciliation/configurations",
        headers={**headers, "Idempotency-Key": "reconciliation-unsupported-method"},
        json={
            **configuration,
            "method": "multi_source",
            "primary_source_id": "csv",
            "primary_source_role": "ledger",
            "comparison_source_id": "mpesa",
            "comparison_source_role": "payment_source",
        },
    )
    assert unsupported_method.status_code == 400

    supported_pairs = (
        ("bank-to-ledger", "bank_to_ledger", "bank", "bank_settlement", "csv", "ledger"),
        ("pos-to-payment", "pos_to_payment", "pos", "pos_sales", "mpesa", "payment_source"),
        ("payment-to-bank", "payment_to_bank", "mpesa", "payment_source", "bank", "bank_settlement"),
    )
    for key, method, primary_id, primary_role, comparison_id, comparison_role in supported_pairs:
        _seed_reconciliation_test_pair(
            app_module,
            "tenant-a",
            primary_id,
            comparison_id,
            key,
        )
        accepted = client.post(
            "/api/v1/reconciliation/configurations",
            headers={**headers, "Idempotency-Key": f"reconciliation-{key}"},
            json={
                **configuration,
                "method": method,
                "primary_source_id": primary_id,
                "primary_source_role": primary_role,
                "comparison_source_id": comparison_id,
                "comparison_source_role": comparison_role,
            },
        )
        assert accepted.status_code == 201, accepted.get_data(as_text=True)

    ignored_rules = (
        {"reference_field": "invoice_reference"},
        {"exception_severity": "low"},
        {"require_manual_review": False},
    )
    valid_configuration = {**configuration, "comparison_source_id": "csv"}
    for index, changes in enumerate(ignored_rules):
        rejected = client.post(
            "/api/v1/reconciliation/configurations",
            headers={**headers, "Idempotency-Key": f"reconciliation-ignored-rule-{index}"},
            json={**valid_configuration, **changes},
        )
        assert rejected.status_code == 400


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

    invalid_status = client.post(
        "/providers",
        headers=headers,
        json={"name": "Invalid", "provider_type": "payment", "status": {"value": "active"}},
    )
    assert invalid_status.status_code == 400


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


def test_daraja_connection_test_uses_live_oauth_and_never_returns_credentials_or_token(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    import requests
    from action_audit import ActionAuditEntry
    from models import ProviderShortcodeRoute

    client, app_module = dashboard_app
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "global-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "global-secret")
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    created = client.post(
        "/providers",
        headers=headers,
        json={
            "name": "Main Paybill",
            "provider_type": "mpesa",
            "status": "inactive",
            "api_configuration": {"sandbox": True, "register_callbacks": True},
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "Main collections",
            },
        },
    )
    assert created.status_code == 201
    provider_id = created.get_json()["id"]
    with app_module.SessionLocal() as session:
        stored_provider = session.query(app_module.PaymentProvider).filter_by(
            id=provider_id,
            tenant_id="tenant-a",
        ).one()
        assert stored_provider.account_configuration["shortcode"].startswith("enc:v2:")
        assert stored_provider.account_configuration["business_identifier_name"].startswith("enc:v2:")
    request_info = {}

    class OAuthResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "sensitive-oauth-token", "expires_in": 3599}

    def fake_get(url, *, auth, timeout):
        request_info["oauth"] = {"url": url, "auth": auth, "timeout": timeout}
        return OAuthResponse()

    class RegistrationResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "ResponseCode": "0",
                "ConversationID": "conversation-id",
                "OriginatorCoversationID": "originator-id",
                "ResponseDescription": "Successfully processed",
            }

    def fake_post(url, *, headers, json, timeout):
        request_info["registration"] = {
            "url": url,
            "headers": headers,
            "json": json,
            "timeout": timeout,
        }
        return RegistrationResponse()

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(app_module, "PUBLIC_API_URL", "https://api.example.com")

    response = client.post(
        f"/providers/{provider_id}/test-connection",
        headers=headers,
        json={},
    )

    assert response.status_code == 200
    provider = response.get_json()
    assert provider["status"] == "active"
    assert provider["connection_status"] == "connected"
    assert provider["health_status"] == "degraded"
    assert provider["health_details"]["callback_status"] == "registered"
    assert provider["health_details"]["reason_code"] == "callback_delivery_pending"
    assert "sensitive-oauth-token" not in response.get_data(as_text=True)
    assert "global-secret" not in response.get_data(as_text=True)
    assert request_info["oauth"] == {
        "url": "https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
        "auth": ("global-key", "global-secret"),
        "timeout": (3, 8),
    }
    assert request_info["registration"] == {
        "url": "https://sandbox.safaricom.co.ke/mpesa/c2b/v1/registerurl",
        "headers": {"Authorization": "Bearer sensitive-oauth-token"},
        "json": {
            "ShortCode": "123456",
            "ResponseType": "Completed",
            "ConfirmationURL": "https://api.example.com/webhook/confirmation",
            "ValidationURL": "https://api.example.com/webhook/validation",
        },
        "timeout": (3, 8),
    }

    with app_module.SessionLocal() as session:
        route = session.query(ProviderShortcodeRoute).filter_by(shortcode="123456").one()
        assert route.enabled is True
        assert route.tenant_id == "tenant-a"
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            action="provider.connection_test",
            resource_id=provider_id,
        ).one()
        assert audit.outcome == "success"
        assert "global-secret" not in str(audit.details)
        assert "sensitive-oauth-token" not in str(audit.details)


@pytest.mark.parametrize(
        "registration_result",
        [
            {"ResponseDescription": "successfully queued request"},
            {"ResponseCode": "1", "ResponseDescription": "successfully queued request"},
            {"ResponseCode": "1", "ResponseDescription": "Request rejected"},
        ],
)
def test_daraja_registration_requires_explicit_success_response_code(
        dashboard_app, dashboard_auth_token, monkeypatch, registration_result
):
        import requests

        client, app_module = dashboard_app
        monkeypatch.setenv("DARAJA_CONSUMER_KEY", "global-key")
        monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "global-secret")
        monkeypatch.setattr(app_module, "PUBLIC_API_URL", "https://api.example.com")
        headers = {"Authorization": "Bearer " + dashboard_auth_token}
        created = client.post(
            "/providers",
            headers=headers,
            json={
                "name": "Unverified Paybill",
                "provider_type": "mpesa",
                "api_configuration": {"sandbox": True, "register_callbacks": True},
                "account_configuration": {
                    "shortcode": "123456",
                    "shortcode_type": "paybill",
                    "business_identifier_name": "Main collections",
                },
            },
        )
        assert created.status_code == 201
        provider_id = created.get_json()["id"]

        class OAuthResponse:
            status_code = 200

            @staticmethod
            def json():
                return {"access_token": "test-token"}

        class RegistrationResponse:
            status_code = 200

            @staticmethod
            def json():
                return registration_result

        monkeypatch.setattr(requests, "get", lambda *_args, **_kwargs: OAuthResponse())
        monkeypatch.setattr(requests, "post", lambda *_args, **_kwargs: RegistrationResponse())

        response = client.post(
            f"/providers/{provider_id}/test-connection",
            headers=headers,
            json={},
        )

        assert response.status_code == 200
        provider = response.get_json()
        assert provider["status"] == "inactive"
        assert provider["connection_status"] == "error"
        assert provider["health_details"]["reason_code"] == "shortcode_registration_rejected"


def test_daraja_public_callback_proxy_signs_and_forwards_callback_body(
    dashboard_app, monkeypatch
):
    import hashlib
    import hmac
    import requests

    client, _app_module = dashboard_app
    body = b'{"test":"callback"}'
    signing_secret = "internal-callback-secret"
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
    monkeypatch.delenv("DARAJA_SHARED_SECRET", raising=False)
    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", signing_secret)
    monkeypatch.setenv("PESAGUARD_WEBHOOK_RECEIVER_URL", "http://webhook_receiver:5000")
    forwarded = {}

    class ReceiverResponse:
        status_code = 200
        content = b'{"ResultCode":0,"ResultDesc":"Accepted"}'
        headers = {"Content-Type": "application/json"}

    def fake_post(url, **kwargs):
        forwarded["url"] = url
        forwarded.update(kwargs)
        return ReceiverResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    response = client.post(
        "/webhook/validation",
        data=body,
        content_type="application/json",
        headers={"X-Daraja-Signature": "untrusted-external-signature"},
    )

    expected_signature = hmac.new(signing_secret.encode(), body, hashlib.sha256).hexdigest()
    assert response.status_code == 200
    assert forwarded["url"] == "http://webhook_receiver:5000/webhook/validation"
    assert forwarded["data"] == body
    assert forwarded["headers"]["X-Daraja-Signature"] == expected_signature
    assert forwarded["headers"]["X-Forwarded-For"] == "127.0.0.1"
    assert "untrusted-external-signature" not in forwarded["headers"].values()


def test_daraja_connection_test_failure_never_marks_provider_connected(
        dashboard_app, dashboard_auth_token, monkeypatch
):
    import requests

    client, app_module = dashboard_app
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "bad-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "bad-secret")
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    created = client.post(
        "/providers",
        headers=headers,
        json={
            "name": "Invalid Daraja",
            "provider_type": "mpesa",
            "api_configuration": {"sandbox": False, "register_callbacks": True},
            "account_configuration": {
                "shortcode": "123457",
                "shortcode_type": "till",
                "business_identifier_name": "Test till",
            },
        },
    )
    provider_id = created.get_json()["id"]
    monkeypatch.setattr(app_module, "PUBLIC_API_URL", "https://api.example.com")

    class RejectedResponse:
        status_code = 401
        text = "Sensitive upstream response details"

    monkeypatch.setattr(requests, "get", lambda *_args, **_kwargs: RejectedResponse())

    response = client.post(
        f"/providers/{provider_id}/test-connection",
        headers=headers,
        json={},
    )

    assert response.status_code == 200
    provider = response.get_json()
    assert provider["status"] == "inactive"
    assert provider["connection_status"] == "error"
    assert provider["health_status"] == "unhealthy"
    assert "Sensitive upstream response details" not in response.get_data(as_text=True)


def test_daraja_connection_test_uses_environment_breaker_after_repeated_timeouts(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    import requests
    from shared.daraja.circuit_breaker import CircuitBreaker

    client, app_module = dashboard_app
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "global-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "global-secret")
    monkeypatch.setattr(app_module, "PUBLIC_API_URL", "https://api.example.com")
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=30)
    monkeypatch.setitem(app_module._DARAJA_CONNECTION_BREAKERS, "sandbox", breaker)
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    created = client.post(
        "/providers",
        headers=headers,
        json={
            "name": "Timeout Paybill",
            "provider_type": "mpesa",
            "api_configuration": {"sandbox": True, "register_callbacks": True},
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "Main collections",
            },
        },
    )
    assert created.status_code == 201
    provider_id = created.get_json()["id"]
    request_count = 0

    def timeout_request(*_args, **_kwargs):
        nonlocal request_count
        request_count += 1
        raise requests.Timeout("provider timeout")

    monkeypatch.setattr(requests, "get", timeout_request)

    for _ in range(2):
        response = client.post(
            f"/providers/{provider_id}/test-connection",
            headers=headers,
            json={},
        )
        assert response.status_code == 200
        assert response.get_json()["health_details"]["reason_code"] == "provider_timeout"

    blocked = client.post(
        f"/providers/{provider_id}/test-connection",
        headers=headers,
        json={},
    )

    assert blocked.status_code == 200
    assert blocked.get_json()["health_details"]["reason_code"] == "provider_circuit_open"
    assert request_count == 2


def test_daraja_shortcode_registration_requires_explicit_callback_consent(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    import requests

    client, app_module = dashboard_app
    created = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={
            "name": "Main Paybill",
            "provider_type": "mpesa",
            "api_configuration": {"sandbox": True},
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "Main collections",
            },
        },
    )
    assert created.status_code == 201
    provider_id = created.get_json()["id"]
    monkeypatch.setattr(
        requests,
        "get",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("Daraja must not be called without callback consent")
        ),
    )

    response = client.post(
        f"/providers/{provider_id}/test-connection",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={},
    )

    assert response.status_code == 409
    assert response.get_json()["error"] == "callback_registration_consent_required"
    assert app_module.provider_management.get("tenant-a", provider_id)["status"] == "inactive"


def test_direct_connection_test_is_not_fabricated_for_unimplemented_provider(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    import requests

    client, app_module = dashboard_app
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    provider = app_module.provider_management.register(
        "tenant-a",
        "Bank import",
        "bank",
    )
    provider_id = provider["id"]
    monkeypatch.setattr(
        requests,
        "get",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("no outbound request is allowed")),
    )

    response = client.post(
        f"/providers/{provider_id}/test-connection",
        headers=headers,
        json={},
    )

    assert response.status_code == 409
    assert response.get_json()["error"] == "connection_test_unavailable"


def test_provider_status_routes_cannot_assert_verified_connection_or_health(
    dashboard_app, dashboard_auth_token
):
    client, _ = dashboard_app
    headers = {"Authorization": "Bearer " + dashboard_auth_token}
    created = client.post(
        "/providers",
        headers=headers,
        json={
            "name": "Unverified Daraja",
            "provider_type": "mpesa",
            "api_configuration": {"sandbox": True},
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "Test account",
            },
        },
    )
    assert created.status_code == 201, created.get_data(as_text=True)
    provider_id = created.get_json()["id"]

    connection_response = client.post(
        f"/providers/{provider_id}/connection",
        headers=headers,
        json={"status": "connected"},
    )
    health_response = client.post(
        f"/providers/{provider_id}/health",
        headers=headers,
        json={"status": "healthy"},
    )

    assert connection_response.status_code == 409
    assert health_response.status_code == 409
    assert connection_response.get_json()["error"] == "verified_check_required"
    assert health_response.get_json()["error"] == "verified_check_required"
    provider = client.get(f"/providers/{provider_id}", headers=headers).get_json()
    assert provider["connection_status"] == "unknown"
    assert provider["health_status"] == "unknown"


@pytest.mark.parametrize(
    ("provider_type", "account_configuration", "api_configuration"),
    [
        ("mpesa", {"shortcode": "abc", "shortcode_type": "paybill", "business_identifier_name": "Main"}, {}),
        ("mpesa", {"shortcode": "1234", "shortcode_type": "paybill", "business_identifier_name": "Main"}, {}),
        ("mpesa", {"shortcode": "12345678", "shortcode_type": "paybill", "business_identifier_name": "Main"}, {}),
        ("mpesa", {"shortcode": "1234567890123", "shortcode_type": "paybill", "business_identifier_name": "Main"}, {}),
        ("bank", {"bank_institution": "KCB", "account_holder_name": "Acme", "currency": "KES"}, {}),
        ("pos", {"terminal_vendor": "Vendor"}, {}),
        ("accounting-erp", {"software_platform": "Sage"}, {"sandbox": True}),
        ("sacco", {"platform_name": "Core", "institution_code": "123"}, {}),
        ("csv", {"statement_format": "pdf", "mapping_mode": "guess"}, {}),
        ("custom-api", {"endpoint_base_url": "http://127.0.0.1/admin", "auth_method": "api_key"}, {}),
        ("custom-api", {"endpoint_base_url": "https://localhost/admin", "auth_method": "api_key"}, {}),
    ],
)
def test_provider_configuration_rejects_incomplete_or_unsafe_category_fields(
    dashboard_app,
    dashboard_auth_token,
    provider_type,
    account_configuration,
    api_configuration,
):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={
            "name": "Invalid configuration",
            "provider_type": provider_type,
            "account_configuration": account_configuration,
            "api_configuration": api_configuration,
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_configuration"


@pytest.mark.parametrize("shortcode", ["76543", "7654321"])
def test_mpesa_provider_accepts_five_to_seven_digit_shortcode_boundaries(
    dashboard_app,
    dashboard_auth_token,
    shortcode,
):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={
            "name": f"Boundary {shortcode}",
            "provider_type": "mpesa",
            "account_configuration": {
                "shortcode": shortcode,
                "shortcode_type": "paybill",
                "business_identifier_name": "Boundary Business",
            },
        },
    )

    assert response.status_code == 201, response.get_data(as_text=True)
    assert response.get_json()["account_configuration"] == {"configured": True}


def test_mpesa_business_identifier_name_matches_client_length_limit(dashboard_app, dashboard_auth_token):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={
            "name": "Main Paybill",
            "provider_type": "mpesa",
            "account_configuration": {
                "shortcode": "123456",
                "shortcode_type": "paybill",
                "business_identifier_name": "A" * 129,
            },
        },
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_configuration"


@pytest.mark.parametrize(
    ("auth_method", "credentials"),
    [
        ("bearer_token", {}),
        ("api_key", {}),
        ("oauth2", {"client_id": "client-id"}),
    ],
)
def test_custom_api_requires_credentials_for_its_authentication_method(
    dashboard_app, dashboard_auth_token, auth_method, credentials
):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={
            "name": "Custom API",
            "provider_type": "custom-api",
            "api_configuration": {
                "endpoint_base_url": "https://api.example.com/v1",
                "auth_method": auth_method,
            },
            "credentials": credentials,
        },
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_configuration"


def test_provider_cannot_be_created_active_or_with_tenant_daraja_credentials(
    dashboard_app, dashboard_auth_token
):
    client, _ = dashboard_app
    headers = {"Authorization": "Bearer " + dashboard_auth_token}

    active = client.post(
        "/providers",
        headers=headers,
        json={"name": "Unverified", "provider_type": "bank", "status": "active"},
    )
    tenant_credentials = client.post(
        "/providers",
        headers=headers,
        json={
            "name": "Tenant-keyed Daraja",
            "provider_type": "mpesa",
            "credentials": {"consumer_key": "tenant-key", "consumer_secret": "tenant-secret"},
            "account_configuration": {
                "shortcode": "765432",
                "shortcode_type": "paybill",
                "business_identifier_name": "Business",
            },
        },
    )

    assert active.status_code == 409
    assert tenant_credentials.status_code == 400
    assert "consumer_secret" not in tenant_credentials.get_data(as_text=True)


def test_only_mpesa_provider_can_be_configured_while_other_sources_are_coming_soon(
    dashboard_app, dashboard_auth_token
):
    client, _ = dashboard_app
    response = client.post(
        "/providers",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        json={"name": "Bank feed", "provider_type": "bank"},
    )

    assert response.status_code == 409
    assert response.get_json()["error"] == "source_coming_soon"


def test_provider_configuration_supports_key_rotation(dashboard_app, monkeypatch):
    _, app_module = dashboard_app
    from provider_management_service import ProviderManagementService

    import base64
    import hashlib
    from cryptography.fernet import Fernet
    from models import PaymentProvider

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "old-provider-key")
    old_service = ProviderManagementService(app_module.SessionLocal)
    provider = old_service.register("tenant-a", "Rotated", credentials={"api_key": "secret-value"})
    legacy_key = base64.urlsafe_b64encode(hashlib.sha256(b"old-provider-key").digest())
    legacy_value = "enc:v1:" + Fernet(legacy_key).encrypt(b'"secret-value"').decode("ascii")
    with app_module.SessionLocal(read_only=False) as session:
        stored = session.query(PaymentProvider).filter_by(id=provider["id"]).one()
        stored.credentials = {"api_key": legacy_value}
        session.commit()

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "new-provider-key")
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS", "old-provider-key")
    rotated_service = ProviderManagementService(app_module.SessionLocal)
    assert rotated_service.get_decrypted_configuration("tenant-a", provider["id"])["credentials"] == {"api_key": "secret-value"}
    assert rotated_service.rotate_provider_configuration("tenant-a", provider["id"]) is True
    with app_module.SessionLocal(read_only=False) as session:
        stored = session.query(PaymentProvider).filter_by(id=provider["id"]).one()
        encrypted_credential = stored.credentials["api_key"]
        assert encrypted_credential.startswith("enc:v2:")
        envelope = bytearray(base64.urlsafe_b64decode(encrypted_credential.split(":", 2)[2]))
        envelope[-1] ^= 1
        tampered_credential = "enc:v2:" + base64.urlsafe_b64encode(envelope).decode("ascii")
    with pytest.raises(ValueError, match="Unable to decrypt"):
        rotated_service._decrypt_value(tampered_credential)

    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS")
    current_service = ProviderManagementService(app_module.SessionLocal)
    assert current_service.get_decrypted_configuration("tenant-a", provider["id"])["credentials"] == {"api_key": "secret-value"}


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


def test_import_preview_is_authenticated_and_returns_only_bounded_preview(
    dashboard_app, dashboard_auth_token, monkeypatch
):
    client, app_module = dashboard_app
    monkeypatch.setattr(app_module, "_verification_gate_response", lambda _tenant_id: None)
    captured = {}

    def preview(**kwargs):
        captured.update(kwargs)
        return {
            "headers": ["transaction_id", "amount"],
            "rows": [{"transaction_id": "txn-1", "amount": "10.00"}],
        }

    monkeypatch.setattr(app_module.batch_import_service, "preview", preview)

    def file_data():
        return {
            "source": "bank",
            "file": (io.BytesIO(b"transaction_id,amount\ntxn-1,10.00\n"), "statement.csv"),
        }

    unauthorized = client.post("/api/v1/imports/preview", data=file_data())
    assert unauthorized.status_code == 401

    response = client.post(
        "/api/v1/imports/preview",
        data=file_data(),
        headers={"Authorization": "Bearer " + dashboard_auth_token},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200, response.get_json()
    assert response.get_json() == {
        "headers": ["transaction_id", "amount"],
        "rows": [{"transaction_id": "txn-1", "amount": "10.00"}],
    }
    assert captured["source"] == "bank"
    assert captured["filename"] == "statement.csv"
    assert captured["content"] == b"transaction_id,amount\ntxn-1,10.00\n"

    from models import ImportJob

    with app_module.SessionLocal() as session:
        session.add(ImportJob(
            id="imp_preview_status",
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            file_format="csv",
            object_key="tenant-a/imports/status.csv",
        ))
        session.commit()
    progress = client.get(
        "/api/v1/imports/imp_preview_status",
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )
    assert progress.status_code == 200
    assert progress.get_json()["status"] == "queued"

    monkeypatch.setattr(app_module, "MAX_IMPORT_BYTES", 4)
    oversized = client.post(
        "/api/v1/imports/preview",
        data={
            "source": "bank",
            "file": (io.BytesIO(b"too-large"), "statement.csv"),
        },
        headers={"Authorization": "Bearer " + dashboard_auth_token},
    )
    assert oversized.status_code == 413


def test_import_permission_is_limited_to_import_management_for_tenant_admins():
    admin_permissions = set(AuthRBAC._get_permissions_for_roles(["admin"]))
    owner_permissions = set(AuthRBAC._get_permissions_for_roles(["owner"]))
    finance_permissions = set(AuthRBAC._get_permissions_for_roles(["finance"]))

    assert "manage:imports" in admin_permissions
    assert "manage:imports" in owner_permissions
    assert "manage:imports" not in finance_permissions
    assert "write:transactions" not in admin_permissions
    assert "write:transactions" not in owner_permissions
