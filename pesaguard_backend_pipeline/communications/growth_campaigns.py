"""Consent-gated dispatch for growth lifecycle email intents."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping

from sqlalchemy.orm import Session

from ..analytics.growth_algorithms import evaluate_lifecycle_triggers
from ..analytics.growth_snapshots import build_tenant_growth_snapshot
from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel
from .core.interfaces import CommunicationProvider, NotificationRequest
from .models import (
    CommunicationConsent,
    CommunicationNotification,
    CommunicationPreference,
    CommunicationTemplate,
)

LIFECYCLE_EMAIL_TYPES = frozenset({
    "welcome",
    "configuration_abandonment",
    "secondary_feature_discovery",
    "weekly_digest",
    "usage_threshold",
    "milestone",
    "at_risk_check_in",
    "win_back",
})


def _marketing_recipient_is_eligible(
    session: Session,
    *,
    tenant_id: str,
    recipient: str,
) -> bool:
    consent = session.query(CommunicationConsent.id).filter_by(
        tenant_id=tenant_id,
        recipient=recipient,
        channel=CommunicationChannel.EMAIL.value,
        purpose="marketing",
        granted=1,
    ).one_or_none()
    if consent is None:
        return False
    preference = session.query(CommunicationPreference).filter_by(
        tenant_id=tenant_id,
        recipient=recipient,
    ).one_or_none()
    if preference is None:
        return True
    channels = preference.channels or []
    return bool(preference.marketing_opt_in) and (
        not channels or CommunicationChannel.EMAIL.value in channels
    )


def enqueue_lifecycle_email(
    service: NotificationService,
    trigger: Mapping[str, Any],
    *,
    recipient: str,
    template_id: str,
    variables: Mapping[str, Any] | None = None,
) -> CommunicationNotification | None:
    """Enqueue a due lifecycle email once, suppressing recipients without opt-in.

    NotificationService rechecks consent before writing its durable outbox entry;
    the outbox worker rechecks consent again immediately before provider delivery.
    """
    trigger_type = trigger.get("type")
    tenant_id = trigger.get("tenant_id")
    workspace_id = trigger.get("workspace_id")
    idempotency_key = trigger.get("idempotency_key")
    if trigger_type not in LIFECYCLE_EMAIL_TYPES:
        raise ValueError("unsupported lifecycle email trigger")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if not isinstance(workspace_id, str) or not workspace_id.strip():
        raise ValueError("workspace_id is required")
    if not isinstance(idempotency_key, str) or not idempotency_key.startswith(
        f"growth:{trigger_type}:{workspace_id}:"
    ):
        raise ValueError("lifecycle trigger idempotency key is invalid")
    if not isinstance(recipient, str) or not recipient.strip():
        raise ValueError("recipient is required")
    if not isinstance(template_id, str) or not template_id.strip():
        raise ValueError("approved marketing template is required")
    if not _marketing_recipient_is_eligible(
        service.session,
        tenant_id=tenant_id,
        recipient=recipient,
    ):
        return None

    request_variables = dict(variables or {})
    request_variables.update({
        "purpose": "marketing",
        "growth_trigger": trigger_type,
        "workspace_id": workspace_id,
        "idempotency_key": idempotency_key,
    })
    return service.enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message="Template-backed PesaGuard growth campaign",
        channel=CommunicationChannel.EMAIL,
        idempotency_key=idempotency_key,
        template_id=template_id,
        variables=request_variables,
    ))


def dispatch_due_lifecycle_emails(
    snapshots: Iterable[Mapping[str, Any]],
    *,
    services_by_tenant: Mapping[str, NotificationService],
    recipients_by_workspace: Mapping[tuple[str, str], str],
    templates_by_trigger: Mapping[str, str],
    now: datetime,
    variables_by_workspace: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate workspace snapshots and enqueue due opted-in emails idempotently.

    A scheduler should call this with tenant-scoped snapshots from existing
    operational data. Missing service, recipient, or approved-template mappings
    are configuration errors and fail loudly; missing opt-in is a normal
    suppression and is reported in the result.
    """
    enqueued: list[str] = []
    suppressed: list[str] = []
    evaluated = 0
    workspace_variables = variables_by_workspace or {}
    for snapshot in snapshots:
        tenant_id = snapshot.get("tenant_id")
        workspace_id = snapshot.get("workspace_id")
        if not isinstance(tenant_id, str) or not isinstance(workspace_id, str):
            raise ValueError("every growth snapshot requires tenant_id and workspace_id")
        service = services_by_tenant.get(tenant_id)
        recipient = recipients_by_workspace.get((tenant_id, workspace_id))
        if service is None or recipient is None:
            raise ValueError("growth snapshot has no tenant service or marketing recipient")
        triggers = evaluate_lifecycle_triggers(snapshot, now=now)
        evaluated += len(triggers)
        for trigger in triggers:
            template_id = templates_by_trigger.get(trigger["type"])
            if not template_id:
                raise ValueError(f"no approved-template mapping for {trigger['type']}")
            notification = enqueue_lifecycle_email(
                service,
                trigger,
                recipient=recipient,
                template_id=template_id,
                variables=workspace_variables.get((tenant_id, workspace_id)),
            )
            if notification is None:
                suppressed.append(trigger["idempotency_key"])
            else:
                enqueued.append(notification.id)
    return {
        "evaluated": evaluated,
        "enqueued": len(enqueued),
        "suppressed": len(suppressed),
        "notification_ids": enqueued,
        "suppressed_idempotency_keys": suppressed,
    }


def dispatch_tenant_lifecycle_campaigns(
    session: Session,
    *,
    tenant_id: str,
    now: datetime,
    provider: CommunicationProvider,
) -> dict[str, Any]:
    """Build and dispatch one active tenant's campaigns from verified records.

    Templates use approved, tenant-owned slugs of ``growth_<trigger-type>``.
    Missing owner identity is reported as unavailable, not replaced with an
    unverified email address.
    """
    snapshot, recipient = build_tenant_growth_snapshot(
        session,
        tenant_id=tenant_id,
        as_of=now,
    )
    if recipient is None:
        return {
            "evaluated": 0,
            "enqueued": 0,
            "suppressed": 0,
            "unavailable": ["verified_workspace_owner_email"],
        }

    triggers = evaluate_lifecycle_triggers(snapshot, now=now)
    if not triggers:
        return {
            "evaluated": 0,
            "enqueued": 0,
            "suppressed": 0,
            "unavailable": [],
        }
    template_slugs = {
        f"growth_{trigger['type']}"
        for trigger in triggers
    }
    templates = session.query(CommunicationTemplate).filter(
        CommunicationTemplate.tenant_id == tenant_id,
        CommunicationTemplate.channel == CommunicationChannel.EMAIL.value,
        CommunicationTemplate.status == "approved",
        CommunicationTemplate.slug.in_(template_slugs),
    ).order_by(
        CommunicationTemplate.slug,
        CommunicationTemplate.version.desc(),
    ).all()
    templates_by_trigger: dict[str, str] = {}
    for template in templates:
        trigger_type = template.slug.removeprefix("growth_")
        templates_by_trigger.setdefault(trigger_type, template.id)

    return dispatch_due_lifecycle_emails(
        [snapshot],
        services_by_tenant={
            tenant_id: NotificationService(session, provider),
        },
        recipients_by_workspace={
            (tenant_id, snapshot["workspace_id"]): recipient,
        },
        templates_by_trigger=templates_by_trigger,
        now=now,
    )
