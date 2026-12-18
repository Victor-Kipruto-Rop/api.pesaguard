from datetime import datetime, timedelta, timezone

import pytest

import app_2
import auth_rbac
from auth_rbac import AuthRBAC, _RevocationBase, configure_revocation_store
from auth_seed import seed_account
from models import Base, Discrepancy, Organization, OrganizationMembership
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    Base.metadata.create_all(engine)
    _RevocationBase.metadata.create_all(engine)

    monkeypatch.setattr(app_2, "engine", engine)
    monkeypatch.setattr(app_2, "primary_engine", engine)
    monkeypatch.setattr(app_2, "SessionLocal", SessionLocal)
    from models import UserAccount

    _RevocationBase.metadata.create_all(engine)
    configure_revocation_store(engine, SessionLocal)
    with SessionLocal() as session:
        session.add(Organization(
            id="org-tenant-a",
            tenant_id="tenant-a",
            name="Tenant A",
            slug="tenant-a",
            status="active",
            settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-admin"}},
        ))
        session.add(UserAccount(
            id="dashboard-feature-user",
            tenant_id="tenant-a",
            username="feature-user",
            roles=["operations"],
            permissions=[],
            status="active",
            authorization_version=1,
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": "org-tenant-a",
            },
        ))
        session.add(OrganizationMembership(
            id="membership-dashboard-feature-user",
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            user_id="dashboard-feature-user",
            role="analyst",
            active=True,
        ))
        session.commit()
    from auth_rbac import AuthRBAC

    token = AuthRBAC.generate_token(
        user_id="dashboard-feature-user",
        username="feature-user",
        tenant_id="tenant-a",
        roles=["operations"],
    )
    app_2.app.config["TESTING"] = True

    with app_2.app.test_client() as test_client:
        yield test_client, {"Authorization": f"Bearer {token}"}


@pytest.fixture
def auth_headers(client):
    seed_account(
        app_2.SessionLocal,
        user_id="features-ops",
        tenant_id="tenant-a",
        roles=["operations"],
    )
    token = AuthRBAC.generate_token(
        user_id="features-ops",
        username="features-ops",
        tenant_id="tenant-a",
        roles=["operations"],
    )
    return {"Authorization": f"Bearer {token}"}


def seed_discrepancy(session, **overrides):
    detected_at = overrides.pop("detected_at", datetime.now(timezone.utc) - timedelta(minutes=15))
    discrepancy = Discrepancy(
        id=overrides.pop("id", "disc-1"),
        trans_id=overrides.pop("trans_id", "TX1"),
        tenant_id=overrides.pop("tenant_id", "tenant-a"),
        source_type=overrides.pop("source_type", "operational"),
        anomaly_type=overrides.pop("anomaly_type", "missing_payment"),
        status=overrides.pop("status", "needs_review"),
        severity=overrides.pop("severity", "critical"),
        details=overrides.pop("details", "Missing payment"),
        resolved=overrides.pop("resolved", False),
        detected_at=detected_at,
        resolved_at=overrides.pop("resolved_at", None),
        assignee=overrides.pop("assignee", None),
        notes=overrides.pop("notes", "Initial note"),
        timeline=overrides.pop("timeline", [{"ts": detected_at.isoformat(), "event": "created", "message": "Created"}]),
    )
    session.add(discrepancy)
    session.commit()
    return discrepancy


def test_discrepancies_include_sla_metadata(client):
    client, auth_headers = client
    with app_2.SessionLocal() as session:
        seed_discrepancy(session, id="disc-sla", severity="critical")

    response = client.get("/discrepancies", headers=auth_headers)
    assert response.status_code == 200
    data = response.get_json()
    assert data["items"][0]["sla_status"] in {"breaching", "warning", "on_track"}
    assert "sla_remaining_minutes" in data["items"][0]


def test_exceptions_routes_preserve_dashboard_endpoint_names():
    expected_endpoints = {
        "discrepancies",
        "get_discrepancy",
        "activity_feed",
        "assignment_queue",
        "discrepancy_event_history",
        "bulk_assign_incidents",
        "search_incidents",
        "incident_filter_presets",
    }

    assert expected_endpoints <= app_2.app.view_functions.keys()


def test_activity_feed_and_assignment_queue_are_available(client):
    client, auth_headers = client
    with app_2.SessionLocal() as session:
        seed_discrepancy(session, id="disc-feed", severity="warning")

    activity = client.get("/activity-feed?limit=5", headers=auth_headers)
    assert activity.status_code == 200
    assert activity.get_json()["items"][0]["event"] == "created"

    queue = client.get("/assignment-queue", headers=auth_headers)
    assert queue.status_code == 200
    assert queue.get_json()["items"][0]["queue_status"] in {"needs_assignment", "assigned"}


def test_dataset_catalog_endpoints_require_auth_and_return_registered_metadata(client):
    client, auth_headers = client

    assert client.get("/api/v1/catalog/datasets").status_code == 401

    catalog = client.get("/api/v1/catalog/datasets", headers=auth_headers)
    assert catalog.status_code == 200
    data = catalog.get_json()
    assert data["version"]
    assert data["datasets"]
    assert "transactions" in {asset["name"] for asset in data["datasets"]}

    details = client.get("/api/v1/catalog/datasets/transactions", headers=auth_headers)
    assert details.status_code == 200
    assert details.get_json()["name"] == "transactions"
    assert details.get_json()["schema"]["transaction_id"] == "string"

    missing = client.get("/api/v1/catalog/datasets/not-registered", headers=auth_headers)
    assert missing.status_code == 404


def test_tenant_analytics_endpoints_exclude_other_tenants(client):
    client, auth_headers = client
    detected_at = datetime.now(timezone.utc) - timedelta(minutes=90)
    resolved_at = detected_at + timedelta(minutes=60)
    with app_2.SessionLocal() as session:
        seed_discrepancy(
            session,
            id="analytics-tenant-a",
            tenant_id="tenant-a",
            severity="critical",
            assignee="tenant-a-operator",
            resolved=True,
            detected_at=detected_at,
            resolved_at=resolved_at,
            status="resolved",
        )
        seed_discrepancy(
            session,
            id="analytics-tenant-b",
            tenant_id="tenant-b",
            severity="critical",
            assignee="tenant-b-operator",
            resolved=True,
            detected_at=detected_at - timedelta(days=1),
            resolved_at=resolved_at,
            status="resolved",
        )

    sla = client.get("/analytics/sla-metrics", headers=auth_headers)
    resolution_times = client.get("/analytics/resolution-times", headers=auth_headers)
    operator_stats = client.get("/analytics/operator-stats", headers=auth_headers)

    assert sla.status_code == 200
    assert sla.get_json()["total"] == 1
    assert resolution_times.status_code == 200
    assert resolution_times.get_json() == {
        "average_resolution_time": 60,
        "median_resolution_time": 60,
        "p95_resolution_time": 60,
    }
    assert operator_stats.status_code == 200
    assert [item["operator"] for item in operator_stats.get_json()] == ["tenant-a-operator"]


def test_discrepancy_detail_is_tenant_scoped(client):
    client, auth_headers = client
    with app_2.SessionLocal() as session:
        seed_discrepancy(session, id="detail-tenant-a", tenant_id="tenant-a")
        seed_discrepancy(session, id="detail-tenant-b", tenant_id="tenant-b")

    own_record = client.get("/discrepancies/detail-tenant-a", headers=auth_headers)
    other_tenant_record = client.get("/discrepancies/detail-tenant-b", headers=auth_headers)

    assert own_record.status_code == 200
    assert own_record.get_json()["id"] == "detail-tenant-a"
    assert other_tenant_record.status_code == 404
