import builtins
import importlib
import os
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone

import pytest

from auth_rbac import AuthRBAC


@pytest.fixture()
def webhook_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{os.path.join(tmpdir, 'pesaguard_test.db')}")
        monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
        monkeypatch.setenv("DARAJA_SHARED_SECRET", "test-secret")
        monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "22" * 32)
        monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
        monkeypatch.setenv("TENANT_ID", "tenant-a")
        monkeypatch.setenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1024")
        import app as webhook_app

        webhook_app = importlib.reload(webhook_app)
        webhook_app.app.config.update(TESTING=True)
        from models import Organization, PaymentProvider

        webhook_app.event_store._ensure_ready()
        with webhook_app.event_store.Session() as session:
            session.add(Organization(
                id="org-tenant-a",
                tenant_id="tenant-a",
                name="Tenant A",
                slug="tenant-a",
                status="active",
            ))
            session.add(PaymentProvider(
                id="provider-tenant-a-123456",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                name="M-Pesa",
                provider_type="mpesa",
                status="active",
                account_configuration={"shortcode": "123456"},
                credentials={},
                api_configuration={},
                provider_metadata={},
                supported_currencies=["KES"],
                capabilities=["c2b"],
                webhook_configuration={},
                health_details={},
            ))
            session.commit()
        with webhook_app.app.test_client() as client:
            yield client
        try:
            webhook_app.event_store.engine.dispose()
        except Exception:
            pass


def _register_local_mpesa_callback_source(webhook_app):
    from models import PaymentProvider

    with webhook_app.event_store.Session() as session:
        provider = session.query(PaymentProvider).filter_by(
            id="provider-tenant-a-123456"
        ).one()
        provider.connection_status = "connected"
        provider.credentials = {
            "consumer_key": {"ciphertext": "test-key-ciphertext"},
            "consumer_secret": {"ciphertext": "test-secret-ciphertext"},
        }
        provider.account_configuration = {
            "account_type": "PAYBILL",
            "shortcode": "123456",
            "callback_url": "https://sandbox.example.test",
        }
        provider.api_configuration = {"environment": "sandbox"}
        provider.health_details = {"callback_status": "registered"}
        session.commit()

    return webhook_app.mpesa_integration_registry.sync_provider(
        "tenant-a",
        "provider-tenant-a-123456",
        organization_id="org-tenant-a",
    )


@pytest.fixture()
def dashboard_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "dashboard_test.db")
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
        monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
        import app_2

        app_2 = importlib.reload(app_2)
        app_2.Base.metadata.create_all(app_2.engine)
        from auth_rbac import _RevocationBase
        _RevocationBase.metadata.create_all(app_2.primary_engine)
        session = app_2.SessionLocal()
        try:
            session.add_all([
                app_2.Organization(
                    id="org-tenant-a",
                    tenant_id="tenant-a",
                    name="Tenant A",
                    slug="tenant-a",
                    owner_user_id="ops-1",
                    status="active",
                    settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
                ),
            ])
            session.add_all([
                app_2.UserAccount(
                    id="ops-1",
                    tenant_id="tenant-a",
                    username="ops",
                    roles=["operator"],
                    permissions=[],
                    status="active",
                    authorization_version=1,
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": "org-tenant-a",
                    },
                ),
                app_2.UserAccount(
                    id="ops-tenant-a",
                    tenant_id="tenant-a",
                    username="ops-tenant-a",
                    roles=["operator"],
                    permissions=[],
                    status="active",
                    authorization_version=1,
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": "org-tenant-a",
                    },
                ),
            ])
            session.add_all([
                app_2.OrganizationMembership(
                    id="membership-tenant-a-ops-1",
                    tenant_id="tenant-a",
                    organization_id="org-tenant-a",
                    user_id="ops-1",
                    role="analyst",
                    active=True,
                ),
                app_2.OrganizationMembership(
                    id="membership-tenant-a-ops-tenant-a",
                    tenant_id="tenant-a",
                    organization_id="org-tenant-a",
                    user_id="ops-tenant-a",
                    role="analyst",
                    active=True,
                ),
            ])
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
        app_2.app.config.update(TESTING=False)
        with app_2.app.test_client() as client:
            yield client, app_2


def test_webhook_rejects_oversized_payload_and_bad_source(webhook_client, monkeypatch):
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=b"{" + b"a" * 1025 + b"}",
        content_type="application/json",
    )
    assert response.status_code == 413

    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "192.0.2.1")
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json={"TransactionType": "Pay Bill", "TransID": "abc", "TransTime": "20240101120000", "TransAmount": "10", "BusinessShortCode": "123456", "MSISDN": "254700000000"},
    )
    assert response.status_code == 403


def test_sandbox_c2b_callback_routes_by_organization_and_replay_is_idempotent(
    webhook_client,
    monkeypatch,
):
    import app as webhook_app
    from models import (
        MpesaCallbackEndpoint,
        MpesaCallbackInboxEvent,
        MpesaServiceConfiguration,
        PaymentProvider,
        Transaction,
    )

    with webhook_app.event_store.Session() as session:
        provider = session.query(PaymentProvider).filter_by(
            id="provider-tenant-a-123456"
        ).one()
        provider.connection_status = "connected"
        provider.credentials = {
            "consumer_key": {"ciphertext": "test-key-ciphertext"},
            "consumer_secret": {"ciphertext": "test-secret-ciphertext"},
        }
        provider.credentials["callback_secret"] = webhook_app.mpesa_configuration._encrypt(
            provider.id,
            "callback_secret",
            "test-callback-route-token-0123456789",
        )
        provider.account_configuration = {
            "account_type": "PAYBILL",
            "shortcode": "123456",
            "callback_url": "https://sandbox.example.test",
        }
        provider.api_configuration = {"environment": "sandbox"}
        provider.health_details = {
            "callback_status": "registered",
            "callback_auth_mode": "token",
        }
        session.commit()

    synced = webhook_app.mpesa_integration_registry.sync_provider(
        "tenant-a",
        "provider-tenant-a-123456",
        organization_id="org-tenant-a",
    )
    assert synced is not None
    integration_id = synced["id"]
    from event_store import _organization_source_exists

    with webhook_app.event_store.Session() as session:
        assert _organization_source_exists(
            session,
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            provider="mpesa",
            account_id=integration_id.upper(),
        )
    queued_drains = []
    monkeypatch.setattr(
        webhook_app,
        "enqueue_mpesa_callback_drain",
        lambda: queued_drains.append(True) or {"status": "queued"},
    )
    transaction_id = "SANDBOX-C2B-REPLAY-001"
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": transaction_id,
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "Currency": "KES",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "BillRefNumber": "LOCAL-ORDER-001",
    }

    with webhook_app.event_store.Session() as session:
        provider = session.query(PaymentProvider).filter_by(
            id="provider-tenant-a-123456"
        ).one()
        provider.health_details = {"callback_status": "registered"}
        session.commit()
    for callback_type in ("confirmation", "validation"):
        unauthenticated = webhook_client.post(
            f"/webhook/mpesa/sandbox/{callback_type}?token=test-callback-route-token-0123456789",
            json={**payload, "TransID": f"SANDBOX-C2B-MISSING-AUTH-{callback_type.upper()}"},
        )
        assert unauthenticated.status_code == 403
    with webhook_app.event_store.Session() as session:
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="SANDBOX-C2B-MISSING-AUTH-CONFIRMATION",
        ).count() == 0
        provider = session.query(PaymentProvider).filter_by(
            id="provider-tenant-a-123456"
        ).one()
        provider.health_details = {
            "callback_status": "registered",
            "callback_auth_mode": "token",
        }
        session.commit()

    rejected = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=wrong-callback-route-token",
        json={**payload, "TransID": "SANDBOX-C2B-REJECTED-001"},
    )
    assert rejected.status_code == 403
    with webhook_app.event_store.Session() as session:
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="SANDBOX-C2B-REJECTED-001",
        ).count() == 0
    first = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=test-callback-route-token-0123456789",
        json=payload,
    )
    assert first.status_code == 200, first.get_data(as_text=True)
    with webhook_app.event_store.Session() as session:
        inbox_event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration_id,
            provider_transaction_id=transaction_id,
        ).one()
        assert inbox_event.status == "pending"
        assert "254700000000" not in inbox_event.payload_ciphertext
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id=transaction_id,
        ).count() == 0
    assert queued_drains == [True]

    import api_core_jobs
    import reconciliation_job
    from pesaguard.workers import status_webhook_evidence
    recorded_outcomes = []
    monkeypatch.setattr(status_webhook_evidence, "record_webhook_outcome", lambda source, outcome, **kwargs: recorded_outcomes.append((source, outcome, kwargs)))
    from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
        MpesaCallbackInbox,
    )
    from pesaguard.workers.transactions import outbox_queue

    monkeypatch.setattr(reconciliation_job, "event_store", webhook_app.event_store)
    monkeypatch.setattr(
        reconciliation_job,
        "AuditSession",
        webhook_app.event_store.Session,
    )
    monkeypatch.setattr(
        MpesaCallbackInbox,
        "_warm_processed_cache",
        staticmethod(lambda _result: None),
    )
    monkeypatch.setattr(
        outbox_queue,
        "enqueue_transaction_outbox_drain",
        lambda: {"status": "queued"},
    )
    drain_result = api_core_jobs.drain_mpesa_callback_inbox(limit=10)
    assert recorded_outcomes == [("mpesa", "success", {"saturated": False})]
    assert drain_result == {
        "status": "ok",
        "claimed": 1,
        "processed": 1,
        "quarantined": 0,
        "retrying": 0,
        "dead_letter": 0,
    }

    unauthenticated_validation = webhook_client.post(
        "/webhook/mpesa/sandbox/validation",
        json=payload,
    )
    assert unauthenticated_validation.status_code == 403
    validation = webhook_client.post(
        "/webhook/mpesa/sandbox/validation?token=test-callback-route-token-0123456789",
        json=payload,
    )
    assert validation.status_code == 200
    replay = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=test-callback-route-token-0123456789",
        json=payload,
    )
    assert replay.status_code == 200, replay.get_data(as_text=True)
    refreshed = webhook_app.mpesa_integration_registry.sync_provider(
        "tenant-a",
        "provider-tenant-a-123456",
        organization_id="org-tenant-a",
        increment_credential_version=False,
    )
    assert refreshed is not None

    with webhook_app.event_store.Session() as session:
        transaction = session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id=transaction_id,
        ).one()
        inbox_event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration_id,
            provider_transaction_id=transaction_id,
        ).one()
        assert inbox_event.status == "processed"
        service = session.query(MpesaServiceConfiguration).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            integration_id=integration_id,
            service_code="C2B",
        ).one()
        confirmation = session.query(MpesaCallbackEndpoint).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            integration_id=integration_id,
            service_code="C2B",
            callback_type="confirmation",
        ).one()
        assert transaction.currency == "KES"
        assert transaction.trans_time == "2026-11-22T09:30:00Z"
        assert service.enabled is True
        assert service.operational_status == "ENABLED"
        assert service.callback_status == "received"
        assert confirmation.status == "received"
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id=transaction_id,
        ).count() == 1

    optional_fields_payload = {
        **payload,
        "TransID": "SANDBOX-C2B-OPTIONAL-CUSTOMER-001",
        "BillRefNumber": "LOCAL-ORDER-OPTIONAL-001",
        "FirstName": "Ada",
        "InvoiceNumber": "INV-OPTIONAL-001",
    }
    optional_fields_payload.pop("TransactionType")
    optional_fields_payload.pop("MSISDN")
    optional_fields_response = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=test-callback-route-token-0123456789",
        json=optional_fields_payload,
    )
    assert optional_fields_response.status_code == 200
    optional_fields_drain = webhook_app.mpesa_callback_inbox.drain(limit=10)
    assert optional_fields_drain["processed"] == 1
    from data_protection import unprotect_payload

    with webhook_app.event_store.Session() as session:
        optional_transaction = session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="SANDBOX-C2B-OPTIONAL-CUSTOMER-001",
        ).one()
        stored_source = unprotect_payload(optional_transaction.raw_payload)["raw_payload"]
        assert stored_source["FirstName"] == "Ada"
        assert stored_source["InvoiceNumber"] == "INV-OPTIONAL-001"

    wrong_scope = webhook_client.post(
        "/webhook/mpesa/production/confirmation?token=test-callback-route-token-0123456789",
        json={**payload, "TransID": "SANDBOX-C2B-WRONG-ENV-001"},
    )
    assert wrong_scope.status_code == 403
    conflicting_replay = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=test-callback-route-token-0123456789",
        json={**payload, "TransAmount": "43.50"},
    )
    assert conflicting_replay.status_code == 200
    conflict_result = webhook_app.mpesa_callback_inbox.drain(limit=10)
    assert conflict_result["quarantined"] == 1
    with webhook_app.event_store.Session() as session:
        conflicting_event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration_id,
            provider_transaction_id=transaction_id,
            status="quarantined",
        ).one()
        assert conflicting_event.last_error_code == "transaction_quarantined"

    with webhook_app.event_store.Session() as session:
        service = session.query(MpesaServiceConfiguration).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            integration_id=integration_id,
            service_code="C2B",
        ).one()
        service.enabled = False
        service.operational_status = "DISABLED"
        session.commit()

    disabled_callback = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation?token=test-callback-route-token-0123456789",
        json={**payload, "TransID": "SANDBOX-C2B-DISABLED-001"},
    )
    assert disabled_callback.status_code == 403
    with webhook_app.event_store.Session() as session:
        assert session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration_id,
            provider_transaction_id="SANDBOX-C2B-DISABLED-001",
        ).count() == 0


def test_legacy_mpesa_confirmation_requires_configured_shared_secret(webhook_client):
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "LEGACY-C2B-UNAUTHENTICATED",
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }

    for callback_path in (
        "/webhook/mpesa/confirmation",
        "/webhook/mpesa/validation",
    ):
        response = webhook_client.post(callback_path, json=payload)
        assert response.status_code == 403


def test_dashboard_api_requires_valid_bearer_token(dashboard_client):
    client, _ = dashboard_client

    unauthorized = client.get("/discrepancies")
    assert unauthorized.status_code == 401

    token = AuthRBAC.generate_token(
        user_id="ops-1",
        username="ops",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    authorized = client.get("/discrepancies", headers={"Authorization": f"Bearer {token}"})
    assert authorized.status_code == 200


def test_dashboard_scopes_results_to_the_authenticated_tenant(dashboard_client):
    client, app_module = dashboard_client

    session = app_module.SessionLocal(read_only=False)
    try:
        session.add_all([
            app_module.Discrepancy(
                id="tenant-a-1",
                trans_id="tenant-a-1",
                tenant_id="tenant-a",
                source_type="operational",
                anomaly_type="missing_payment",
                status="needs_review",
                severity="critical",
                details="tenant a mismatch",
                resolved=False,
            ),
            app_module.Discrepancy(
                id="tenant-b-1",
                trans_id="tenant-b-1",
                tenant_id="tenant-b",
                source_type="operational",
                anomaly_type="duplicate",
                status="needs_review",
                severity="warning",
                details="tenant b mismatch",
                resolved=False,
            ),
        ])
        session.commit()
    finally:
        session.close()

    token = AuthRBAC.generate_token(
        user_id="ops-tenant-a",
        username="ops",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    response = client.get("/discrepancies", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    payload = response.get_json()
    assert all(item["tenant_id"] == "tenant-a" for item in payload["items"])


def test_webhook_persists_before_processing_and_ignores_replays(webhook_client, monkeypatch):
    import app as webhook_app

    integration = _register_local_mpesa_callback_source(webhook_app)
    assert integration is not None
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "abc-123",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "provider_account_id": "untrusted-account",
        "Provider": "mpesa",
        "Currency": "KES",
        "BillRefNumber": "test-ref-abc-123",
        "schema_version": "1.0",
    }

    first_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"},
    )
    assert first_response.status_code == 200
    import app as webhook_app
    from models import MpesaCallbackInboxEvent, PaymentProvider, Transaction

    with webhook_app.event_store.Session() as session:
        session.query(PaymentProvider).filter_by(id="provider-tenant-a-123456").one()
        inbox_event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration["id"],
            provider_transaction_id="abc-123",
        ).one()
        assert inbox_event.organization_id == "org-tenant-a"
        assert inbox_event.environment == "sandbox"
        assert inbox_event.status == "pending"
        assert "254700000000" not in inbox_event.payload_ciphertext
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="ABC-123",
        ).count() == 0

    import api_core_jobs
    import reconciliation_job
    from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
        MpesaCallbackInbox,
    )
    from pesaguard.workers.transactions import outbox_queue

    monkeypatch.setattr(webhook_app, "enqueue_mpesa_callback_drain", lambda: {"status": "queued"})
    monkeypatch.setattr(reconciliation_job, "event_store", webhook_app.event_store)
    monkeypatch.setattr(reconciliation_job, "AuditSession", webhook_app.event_store.Session)
    monkeypatch.setattr(
        MpesaCallbackInbox,
        "_warm_processed_cache",
        staticmethod(lambda _result: None),
    )
    monkeypatch.setattr(
        outbox_queue,
        "enqueue_transaction_outbox_drain",
        lambda: {"status": "queued"},
    )
    assert api_core_jobs.drain_mpesa_callback_inbox(limit=10) == {
        "status": "ok",
        "claimed": 1,
        "processed": 1,
        "quarantined": 0,
        "retrying": 0,
        "dead_letter": 0,
    }

    with webhook_app.event_store.Session() as session:
        inbox_event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            integration_id=integration["id"],
            provider_transaction_id="abc-123",
        ).one()
        transaction = session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="ABC-123",
        ).one()
        assert inbox_event.status == "processed"
        assert transaction.provider == "mpesa"
        assert transaction.provider_account_id == integration["id"].upper()
        assert transaction.business_short_code == "123456"

    duplicate_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"},
    )
    assert duplicate_response.status_code == 200
    assert "duplicate callback ignored" in duplicate_response.get_json()["ResultDesc"].lower()


def test_callback_queue_failure_is_recovered_by_scheduler(webhook_client, monkeypatch):
    import app as webhook_app
    import workflow_scheduler
    from models import MpesaCallbackInboxEvent

    assert _register_local_mpesa_callback_source(webhook_app) is not None
    callback_queue_attempts = []
    monkeypatch.setattr(
        webhook_app,
        "enqueue_mpesa_callback_drain",
        lambda: callback_queue_attempts.append(True) or {"status": "deferred"},
    )
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "CALLBACK-QUEUE-RECOVERY",
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }

    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"},
    )

    assert response.status_code == 200
    assert callback_queue_attempts == [True]
    with webhook_app.event_store.Session() as session:
        event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            provider_transaction_id="CALLBACK-QUEUE-RECOVERY",
        ).one()
        assert event.status == "pending"

    scheduled = []
    monkeypatch.setattr(
        workflow_scheduler,
        "enqueue_mpesa_callback_drain",
        lambda *, limit: scheduled.append(limit) or {"status": "queued"},
    )
    recovery = workflow_scheduler.queue_pending_mpesa_callback_drain(
        webhook_app.event_store.Session,
        limit=13,
    )

    assert recovery == {"status": "queued", "eligible": 1}
    assert scheduled == [13]


def test_malformed_mpesa_callback_is_rejected_before_persistence(webhook_client, monkeypatch):
    import app as webhook_app
    from models import MpesaCallbackInboxEvent

    monkeypatch.setattr(
        webhook_app,
        "enqueue_mpesa_callback_drain",
        lambda: {"status": "queued"},
    )
    for payload in (
        {
            "TransactionType": "Pay Bill",
            "TransID": "CALLBACK-INVALID-AMOUNT",
            "TransTime": "20261122123000",
            "TransAmount": "not-a-number",
            "BusinessShortCode": "123456",
            "MSISDN": "254700000000",
        },
        {
            "TransactionType": "Pay Bill",
            "TransID": "CALLBACK-INVALID-TIME",
            "TransTime": "not-a-timestamp",
            "TransAmount": "42.50",
            "BusinessShortCode": "123456",
            "MSISDN": "254700000000",
        },
    ):
        response = webhook_client.post(
            "/webhook/mpesa/confirmation",
            json=payload,
            headers={"X-Daraja-Shared-Secret": "test-secret"},
        )
        assert response.status_code == 400

    with webhook_app.event_store.Session() as session:
        assert session.query(MpesaCallbackInboxEvent).filter(
            MpesaCallbackInboxEvent.tenant_id == "tenant-a",
            MpesaCallbackInboxEvent.provider_transaction_id.in_(
                ["CALLBACK-INVALID-AMOUNT", "CALLBACK-INVALID-TIME"]
            ),
        ).count() == 0


def test_callback_worker_retries_transient_ingestion_failure(webhook_client, monkeypatch):
    import app as webhook_app
    from models import MpesaCallbackInboxEvent
    from pesaguard_backend_pipeline.event_store import ProcessResult
    from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
        MpesaCallbackInbox,
    )

    assert _register_local_mpesa_callback_source(webhook_app) is not None
    monkeypatch.setattr(
        webhook_app,
        "enqueue_mpesa_callback_drain",
        lambda: {"status": "queued"},
    )
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "CALLBACK-TRANSIENT-FAILURE",
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"},
    )
    assert response.status_code == 200

    def fail_ingestion(*_args, **_kwargs):
        raise RuntimeError("temporary storage failure")

    ingestion_service = webhook_app.mpesa_callback_inbox._ingestion_service
    monkeypatch.setattr(ingestion_service, "ingest", fail_ingestion)
    first_result = webhook_app.mpesa_callback_inbox.drain(limit=10)

    assert first_result["retrying"] == 1
    with webhook_app.event_store.Session() as session:
        event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            provider_transaction_id="CALLBACK-TRANSIENT-FAILURE",
        ).one()
        assert event.status == "retrying"
        assert event.last_error_code == "processing_error"
        assert event.available_at.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
        event.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        session.commit()

    monkeypatch.setattr(
        ingestion_service,
        "ingest",
        lambda *_args, **_kwargs: types.SimpleNamespace(result=ProcessResult.STORED),
    )
    monkeypatch.setattr(
        MpesaCallbackInbox,
        "_warm_processed_cache",
        staticmethod(lambda _result: None),
    )
    retry_result = webhook_app.mpesa_callback_inbox.drain(limit=10)

    assert retry_result["processed"] == 1
    with webhook_app.event_store.Session() as session:
        event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            provider_transaction_id="CALLBACK-TRANSIENT-FAILURE",
        ).one()
        assert event.status == "processed"
        assert event.attempt_count == 2


def test_callback_worker_reclaims_expired_processing_lease(webhook_client, monkeypatch):
    import app as webhook_app
    from models import MpesaCallbackInboxEvent
    from pesaguard_backend_pipeline.event_store import ProcessResult
    from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
        MpesaCallbackInbox,
    )

    assert _register_local_mpesa_callback_source(webhook_app) is not None
    monkeypatch.setattr(
        webhook_app,
        "enqueue_mpesa_callback_drain",
        lambda: {"status": "queued"},
    )
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "CALLBACK-EXPIRED-LEASE",
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"},
    )
    assert response.status_code == 200
    with webhook_app.event_store.Session() as session:
        event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            provider_transaction_id="CALLBACK-EXPIRED-LEASE",
        ).one()
        event.status = "processing"
        event.attempt_count = 1
        event.lease_owner = "crashed-worker"
        event.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        session.commit()

    ingestion_service = webhook_app.mpesa_callback_inbox._ingestion_service
    monkeypatch.setattr(
        ingestion_service,
        "ingest",
        lambda *_args, **_kwargs: types.SimpleNamespace(result=ProcessResult.STORED),
    )
    monkeypatch.setattr(
        MpesaCallbackInbox,
        "_warm_processed_cache",
        staticmethod(lambda _result: None),
    )
    result = webhook_app.mpesa_callback_inbox.drain(limit=10)

    assert result["processed"] == 1
    with webhook_app.event_store.Session() as session:
        event = session.query(MpesaCallbackInboxEvent).filter_by(
            tenant_id="tenant-a",
            provider_transaction_id="CALLBACK-EXPIRED-LEASE",
        ).one()
        assert event.status == "processed"
        assert event.attempt_count == 2


def test_unscoped_mpesa_callbacks_are_disabled_in_deployments(
    webhook_client,
    monkeypatch,
):
    import app as webhook_app

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setattr(webhook_app, "runtime_environment", lambda: "production")
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "LEGACY-CALLBACK-PRODUCTION",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }

    for path in (
        "/webhook/mpesa/confirmation",
        "/webhook/mpesa/validation",
    ):
        response = webhook_client.post(
            path,
            json=payload,
            headers={"X-Daraja-Shared-Secret": "test-secret"},
        )
        assert response.status_code == 410


def test_webhook_health_returns_ok_when_services_available(webhook_client, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    import health as health_module
    importlib.reload(health_module)

    response = webhook_client.get("/health")
    assert response.status_code in (200, 503)
    assert "status" in response.json


def test_webhook_health_redacts_dependency_error_details(webhook_client, monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(webhook_app, "build_health_payload", lambda: {
        "status": "failed",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "failed", "error": "postgres://user:secret@db.internal"},
            "redis": {"status": "failed", "error": "redis://user:secret@cache.internal"},
        },
    })

    response = webhook_client.get("/health")

    assert response.status_code == 503
    assert "secret" not in response.get_data(as_text=True)
    assert response.json["checks"]["database"] == {"status": "failed"}
    assert response.json["checks"]["redis"] == {"status": "failed"}


def test_webhook_liveness_does_not_check_dependencies(webhook_client, monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(
        webhook_app,
        "build_health_payload",
        lambda: pytest.fail("liveness must not call dependency checks"),
    )

    response = webhook_client.get("/livez")

    assert response.status_code == 200
    assert response.json == {"status": "alive"}


def test_dashboard_health_returns_ok_when_services_available(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    import health as health_module
    importlib.reload(health_module)

    response = client.get("/health")
    assert response.status_code in (200, 503)
    assert "checks" in response.json


def test_legacy_liveness_and_readiness_probes_bypass_redis_rate_limiting(
    dashboard_client, monkeypatch
):
    client, dashboard_app = dashboard_client
    monkeypatch.setattr(
        dashboard_app.api_rate_limiter,
        "is_allowed",
        lambda *_args, **_kwargs: pytest.fail("health probes must not use Redis rate limiting"),
    )
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {
        "status": "degraded",
        "checks": {
            "database": {"status": "ok"},
            "redis": {"status": "failed", "error": "private redis endpoint"},
        },
    })

    liveness = client.get("/livez")
    readiness = client.get("/readyz")

    assert liveness.status_code == 200
    assert liveness.get_json() == {"status": "alive"}
    assert readiness.status_code == 503
    assert readiness.get_json()["status"] == "degraded"
    assert "private redis endpoint" not in readiness.get_data(as_text=True)


def test_public_status_is_sanitized_and_allows_the_status_site(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    import public_status

    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "public-website", "name": "Public website", "status": "operational"},
        {"id": "dashboard-site", "name": "Dashboard", "status": "operational"},
        {"id": "documentation-site", "name": "Documentation", "status": "operational"},
        {"id": "status-site", "name": "Status website", "status": "operational"},
    ])
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {
        "status": "degraded",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "failed", "error": "private broker detail"},
            "redis": {"status": "ok"},
            "daraja": {"status": "degraded", "reason": "private provider detail"},
        },
    })

    response = client.get(
        "/public/status",
        headers={"Origin": "https://status.pesaguard.co.ke"},
    )

    assert response.status_code == 503
    assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"
    assert response.headers["Cache-Control"] == "no-store"
    assert "private broker detail" not in response.get_data(as_text=True)
    assert "private provider detail" not in response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["verified"] is True
    assert payload["overall"]["status"] == "partial_outage"
    assert payload["generatedAt"].endswith("Z")
    services = {service["id"]: service["status"] for service in payload["services"]}
    assert set(services) == {"dashboard", "core-api", "payment-processing", "payment-reconciliation", "notifications"}
    assert services["core-api"] == "degraded"
    assert services["payment-processing"] == "outage"


def test_public_status_cors_preflight_accepts_status_site(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)

    for endpoint, method in (
        ("/public/status", "GET"),
        ("/public/status/subscriptions", "POST"),
    ):
        response = client.options(
            endpoint,
            headers={
                "Origin": "https://status.pesaguard.co.ke",
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "content-type",
            },
        )

        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"
        assert "POST" in response.headers["Access-Control-Allow-Methods"]
        assert "Content-Type" in response.headers["Access-Control-Allow-Headers"]


def test_public_contact_cors_preflight_accepts_public_website(dashboard_client, monkeypatch):
    client, app_module = dashboard_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("FLASK_ENV", raising=False)
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setattr(
        app_module.api_rate_limiter,
        "is_allowed",
        lambda *_args, **_kwargs: (True, {}),
    )
    import rate_limiter

    monkeypatch.setattr(rate_limiter, "runtime_environment", lambda: "development")
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(
        rate_limiter,
        "_redis_limiter",
        type(
            "_AllowedRedisLimiter",
            (),
            {"is_allowed": lambda *_args, **_kwargs: (True, {})},
        )(),
    )

    response = client.options(
        "/public/contact",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://www.pesaguard.co.ke"
    assert "POST" in response.headers["Access-Control-Allow-Methods"]
    assert "Idempotency-Key" in response.headers["Access-Control-Allow-Headers"]

    for old_origin in (
        "https://pesaguard.co.ke",
        "https://ww.pesaguard.co.ke",
        "https://untrusted.example",
    ):
        rejected_origin = client.options(
            "/public/contact",
            headers={
                "Origin": old_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,idempotency-key",
            },
        )
        assert rejected_origin.status_code == 403

    submitted = client.post(
        "/public/contact",
        json={},
        headers={"Origin": "https://www.pesaguard.co.ke"},
    )
    assert submitted.status_code == 400
    assert submitted.get_json()["error"] == "invalid_idempotency_key"


def test_public_contact_cors_keeps_public_site_when_explicit_list_omits_it(
    dashboard_client, monkeypatch
):
    client, _ = dashboard_client
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://app.pesaguard.co.ke",
    )

    response = client.options(
        "/contact",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://www.pesaguard.co.ke"
    assert "Idempotency-Key" in response.headers["Access-Control-Allow-Headers"]

    unrelated = client.options(
        "/health",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert unrelated.status_code == 403


def test_status_origin_remains_allowed_when_explicit_api_cors_list_omits_it(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "https://api.pesaguard.co.ke")
    import public_status

    monkeypatch.setattr(public_status, "_site_services", lambda: [])
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {"status": "ok", "checks": {}})

    preflight = client.options(
        "/public/status/subscriptions",
        headers={
            "Origin": "https://status.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"

    response = client.get(
        "/public/status",
        headers={"Origin": "https://status.pesaguard.co.ke"},
    )
    assert response.status_code == 503
    assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"

    protected_preflight = client.options(
        "/health",
        headers={
            "Origin": "https://status.pesaguard.co.ke",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert protected_preflight.status_code == 403


def test_development_status_site_origins_are_allowed_without_widening_production(dashboard_client, monkeypatch):
    from api import dashboard_app

    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    response = client.options(
        "/public/status",
        headers={
            "Origin": "http://localhost:4175",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:4175"

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert "http://localhost:4175" not in dashboard_app._cors_allowed_origins()


def test_development_public_site_origins_are_allowed_for_assisted_onboarding(
    dashboard_client,
    monkeypatch,
):
    from api import dashboard_app

    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    for origin in ("http://localhost:3002", "http://127.0.0.1:3002"):
        response = client.options(
            "/public/status",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "content-type,idempotency-key",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == origin
        assert "idempotency-key" in response.headers["Access-Control-Allow-Headers"].lower()

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert "http://localhost:3002" not in dashboard_app._cors_allowed_origins()
    assert "http://127.0.0.1:3002" not in dashboard_app._cors_allowed_origins()


def test_check_kafka_connectivity_returns_failed_when_kafka_dependency_is_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "kafka", types.ModuleType("kafka"))
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_kafka_connectivity()
    assert result["status"] == "failed"
    assert result["kafka"]["status"] == "failed"
    assert "kafka-python not installed" in result["kafka"]["error"]


def test_check_kafka_connectivity_returns_failed_when_connection_fails(monkeypatch):
    class FakeProducer:
        def __init__(self, *args, **kwargs):
            pass

        def bootstrap_connected(self):
            return False

        def close(self, timeout=None):
            pass

    kafka_module = types.ModuleType("kafka")
    kafka_module.KafkaProducer = FakeProducer
    monkeypatch.setitem(sys.modules, "kafka", kafka_module)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_kafka_connectivity()
    assert result["status"] == "failed"
    assert result["kafka"]["status"] == "failed"
    assert "unable to connect to Kafka brokers" in result["kafka"]["error"]


def test_check_redis_connectivity_returns_failed_when_dependency_is_missing(monkeypatch):
    original_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "redis":
            raise ImportError("redis package not installed")
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_redis_connectivity()
    assert result["status"] == "failed"
    assert result["redis"]["status"] == "failed"
    assert "redis package not installed" in result["redis"]["error"]


def test_check_redis_connectivity_returns_failed_when_ping_fails(monkeypatch):
    class FakeClient:
        def ping(self):
            raise ConnectionError("unable to reach redis")

    fake_redis = types.ModuleType("redis")
    fake_redis.from_url = staticmethod(lambda *args, **kwargs: FakeClient())
    monkeypatch.setitem(sys.modules, "redis", fake_redis)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_redis_connectivity()
    assert result["status"] == "failed"
    assert result["redis"]["status"] == "failed"
    assert "unable to reach redis" in result["redis"]["error"].lower()


def test_enqueue_transaction_event_returns_failed_when_rq_dependency_is_missing(monkeypatch):
    original_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name in ("redis", "rq"):
            raise ImportError("required package not installed")
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    import background_tasks as background_tasks_module
    importlib.reload(background_tasks_module)

    result = background_tasks_module.enqueue_transaction_event("mpesa.transactions.raw", {"TransID": "abc"})
    assert result["status"] == "failed"
    assert result["error"] == "queue_unavailable"


def test_enqueue_transaction_event_queues_job_when_redis_available(monkeypatch):
    class FakeJob:
        id = "fake-job-id"

    class FakeQueue:
        def __init__(self, *args, **kwargs):
            pass

        def enqueue(self, fn, topic, payload, job_timeout=None):
            assert topic == "mpesa.transactions.raw"
            assert payload["TransID"] == "abc"
            return FakeJob()

    class FakeConnection:
        def __init__(self, redis_conn):
            self.redis_conn = redis_conn

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            return False

    class FakeRedisClient:
        pass

    fake_redis = types.ModuleType("redis")
    fake_redis.from_url = staticmethod(lambda *args, **kwargs: FakeRedisClient())
    fake_rq = types.ModuleType("rq")
    fake_rq.Queue = FakeQueue
    fake_rq.Connection = FakeConnection

    monkeypatch.setitem(sys.modules, "redis", fake_redis)
    monkeypatch.setitem(sys.modules, "rq", fake_rq)
    import background_tasks as background_tasks_module
    importlib.reload(background_tasks_module)

    result = background_tasks_module.enqueue_transaction_event("mpesa.transactions.raw", {"TransID": "abc"})
    assert result["status"] == "queued"
    assert result["job_id"] == "fake-job-id"
    assert result["queue"] == "transaction_events"


def test_check_database_connection_returns_failed_for_invalid_database_path(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        invalid_dir = os.path.join(tmpdir, "missing")
        bad_db_url = f"sqlite:////{invalid_dir}/pesaguard.db"
        monkeypatch.setenv("DATABASE_URL", bad_db_url)
        import health as health_module
        importlib.reload(health_module)

        result = health_module.check_database_connection()
        assert result["status"] == "failed"
        assert result["database"]["status"] == "failed"
        assert "unable to open database file" in result["database"]["error"] or "unable to open database file" in result["database"]["error"].lower()
