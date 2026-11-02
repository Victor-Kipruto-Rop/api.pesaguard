from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timezone

import pesaguard_backend_pipeline.communications.models  # noqa: F401
from pesaguard_backend_pipeline.analytics.growth_algorithms import evaluate_lifecycle_triggers
from pesaguard_backend_pipeline.communications.application.notification_service import NotificationService
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.interfaces import ProviderMessage
from pesaguard_backend_pipeline.communications.domain import set_consent
from pesaguard_backend_pipeline.communications.growth_campaigns import (
    dispatch_due_lifecycle_emails,
    dispatch_tenant_lifecycle_campaigns,
    enqueue_lifecycle_email,
)
from pesaguard_backend_pipeline.communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationTemplate,
)
from pesaguard_backend_pipeline.models import Base, TenantRecord, UserIdentity


class EmailProvider:
    name = "test_email"
    supported_channels = frozenset({CommunicationChannel.EMAIL})

    def validate_recipient(self, channel, recipient):
        assert channel is CommunicationChannel.EMAIL
        return recipient

    def send(self, request):
        return ProviderMessage(self.name, "message-1", "accepted")


def _session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_growth_triggers_require_strong_evidence_and_only_fire_on_threshold_crossing():
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    base = {
        "tenant_id": "tenant-a",
        "workspace_id": "workspace-a",
        "first_reconciliation_at": now - timedelta(days=8),
        "steady_activity_days": 7,
        "feature_propensity": 0.9,
        "monthly_usage_ratio": 0.96,
        "previous_monthly_usage_ratio": 0.96,
        "monthly_usage_period": "2026-10",
        "reconciled_transaction_count": 12_000,
        "previous_reconciled_transaction_count": 10_500,
    }

    assert evaluate_lifecycle_triggers(base, now=now) == []
    eligible = evaluate_lifecycle_triggers(
        {
            **base,
            "first_reconciliation_source_count": 1,
            "high_value_workspace": True,
            "advanced_feature_adopted": False,
            "previous_monthly_usage_ratio": 0.79,
            "previous_reconciled_transaction_count": 9_999,
        },
        now=now,
    )

    types = [trigger["type"] for trigger in eligible]
    assert "secondary_feature_discovery" in types
    assert "usage_threshold" in types
    assert types.count("usage_threshold") == 2
    assert "milestone" in types


def test_secondary_feature_campaign_requires_explicit_non_adoption_evidence():
    from datetime import timedelta

    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    snapshot = {
        "tenant_id": "tenant-a",
        "workspace_id": "workspace-a",
        "first_reconciliation_at": now - timedelta(days=8),
        "first_reconciliation_source_count": 1,
        "high_value_workspace": True,
        "feature_propensity": 0.9,
        "steady_activity_days": 7,
    }

    assert "secondary_feature_discovery" not in {
        trigger["type"] for trigger in evaluate_lifecycle_triggers(snapshot, now=now)
    }
    snapshot["advanced_feature_adopted"] = False
    assert "secondary_feature_discovery" in {
        trigger["type"] for trigger in evaluate_lifecycle_triggers(snapshot, now=now)
    }


def test_growth_campaign_dispatch_suppresses_missing_consent_and_is_idempotent():
    session = _session()
    template = CommunicationTemplate(
        id="growth-template",
        tenant_id="tenant-a",
        slug="welcome",
        version=1,
        channel="email",
        body="Welcome {workspace_id}",
        variables=["workspace_id"],
        status="approved",
    )
    session.add(template)
    session.commit()
    service = NotificationService(session, EmailProvider())
    trigger = {
        "type": "welcome",
        "tenant_id": "tenant-a",
        "workspace_id": "workspace-a",
        "idempotency_key": "growth:welcome:workspace-a:event-1",
    }

    assert enqueue_lifecycle_email(
        service,
        trigger,
        recipient="owner@example.test",
        template_id=template.id,
    ) is None
    assert session.query(CommunicationNotification).count() == 0
    assert session.query(CommunicationOutboxEntry).count() == 0

    set_consent(
        session,
        tenant_id="tenant-a",
        recipient="owner@example.test",
        channel=CommunicationChannel.EMAIL,
        purpose="marketing",
        granted=True,
        source="explicit_opt_in",
    )
    first = enqueue_lifecycle_email(
        service,
        trigger,
        recipient="owner@example.test",
        template_id=template.id,
    )
    second = enqueue_lifecycle_email(
        service,
        trigger,
        recipient="owner@example.test",
        template_id=template.id,
    )
    session.commit()

    assert first is not None
    assert second is not None
    assert first.id == second.id
    assert session.query(CommunicationNotification).count() == 1
    assert session.query(CommunicationOutboxEntry).count() == 1
    session.close()


def test_snapshot_dispatch_creates_outbox_notification_only_after_opt_in():
    session = _session()
    template = CommunicationTemplate(
        id="growth-template",
        tenant_id="tenant-a",
        slug="welcome",
        version=1,
        channel="email",
        body="Welcome {workspace_id}",
        variables=["workspace_id"],
        status="approved",
    )
    session.add(template)
    session.commit()
    service = NotificationService(session, EmailProvider())
    snapshot = {
        "tenant_id": "tenant-a",
        "workspace_id": "workspace-a",
        "events": [{
            "type": "USER_REGISTERED",
            "id": "registration-1",
            "occurred_at": datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc),
        }],
    }
    dispatch_inputs = {
        "services_by_tenant": {"tenant-a": service},
        "recipients_by_workspace": {("tenant-a", "workspace-a"): "owner@example.test"},
        "templates_by_trigger": {"welcome": template.id},
        "now": datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc),
    }

    suppressed = dispatch_due_lifecycle_emails([snapshot], **dispatch_inputs)
    assert suppressed["evaluated"] == 1
    assert suppressed["enqueued"] == 0
    assert suppressed["suppressed"] == 1

    set_consent(
        session,
        tenant_id="tenant-a",
        recipient="owner@example.test",
        channel=CommunicationChannel.EMAIL,
        purpose="marketing",
        granted=True,
        source="explicit_opt_in",
    )
    delivered_to_outbox = dispatch_due_lifecycle_emails([snapshot], **dispatch_inputs)
    session.commit()

    assert delivered_to_outbox["enqueued"] == 1
    assert delivered_to_outbox["suppressed"] == 0
    assert session.query(CommunicationNotification).count() == 1
    assert session.query(CommunicationOutboxEntry).count() == 1
    session.close()


def test_tenant_campaign_dispatch_uses_verified_owner_and_approved_tenant_template():
    session = _session()
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    session.add_all([
        TenantRecord(
            tenant_id="tenant-a",
            platform_id="platform",
            name="Tenant A",
            slug="tenant-a",
            owner_user_id="owner-a",
            status="active",
            created_at=now,
            updated_at=now,
        ),
        UserIdentity(
            user_id="owner-a",
            tenant_id="tenant-a",
            external_id="owner-a",
            email="owner@example.test",
            email_verified=True,
            status="ACTIVE",
            created_at=now,
        ),
        CommunicationTemplate(
            id="growth-welcome",
            tenant_id="tenant-a",
            slug="growth_welcome",
            version=1,
            channel="email",
            body="Welcome {workspace_id}",
            variables=["workspace_id"],
            status="approved",
        ),
    ])
    set_consent(
        session,
        tenant_id="tenant-a",
        recipient="owner@example.test",
        channel=CommunicationChannel.EMAIL,
        purpose="marketing",
        granted=True,
        source="explicit_opt_in",
    )
    session.commit()

    result = dispatch_tenant_lifecycle_campaigns(
        session,
        tenant_id="tenant-a",
        now=now,
        provider=EmailProvider(),
    )

    assert result["evaluated"] == 1
    assert result["enqueued"] == 1
    notification = session.query(CommunicationNotification).one()
    assert notification.tenant_id == "tenant-a"
    assert notification.recipient == "owner@example.test"
    assert notification.template_id == "growth-welcome"
    session.close()


def test_tenant_campaign_dispatch_reports_unverified_owner_as_unavailable():
    session = _session()
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    session.add(TenantRecord(
        tenant_id="tenant-a",
        platform_id="platform",
        name="Tenant A",
        slug="tenant-a",
        owner_user_id="owner-a",
        status="active",
        created_at=now,
        updated_at=now,
    ))
    session.add(UserIdentity(
        user_id="owner-a",
        tenant_id="tenant-a",
        external_id="owner-a",
        email="owner@example.test",
        email_verified=False,
        status="ACTIVE",
        created_at=now,
    ))
    session.commit()

    result = dispatch_tenant_lifecycle_campaigns(
        session,
        tenant_id="tenant-a",
        now=now,
        provider=EmailProvider(),
    )

    assert result["unavailable"] == ["verified_workspace_owner_email"]
    assert session.query(CommunicationNotification).count() == 0
    session.close()
