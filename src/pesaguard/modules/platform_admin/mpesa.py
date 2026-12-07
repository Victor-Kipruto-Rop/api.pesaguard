"""Explicit, secret-free M-Pesa inventory and audited C2B controls."""
from __future__ import annotations

from datetime import UTC, datetime
import hashlib

from fastapi import HTTPException
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import (
    MpesaCallbackEndpoint, MpesaIntegration, MpesaServiceConfiguration,
    Organization, PaymentProvider,
)
from pesaguard.modules.audit.action_audit import (
    ActionAuditEntry, ActionAuditRecord, persist_audit_event,
)


def instant(value):
    if value is None:
        return None
    return value.replace(tzinfo=UTC).isoformat() if value.tzinfo is None else value.astimezone(UTC).isoformat()


def inventory(session: Session, *, search: str, environment: str, limit: int, offset: int) -> dict:
    query = session.query(MpesaIntegration, Organization, PaymentProvider).join(
        Organization, and_(Organization.id == MpesaIntegration.organization_id,
                           Organization.tenant_id == MpesaIntegration.tenant_id),
    ).join(PaymentProvider, and_(PaymentProvider.id == MpesaIntegration.provider_id,
                                PaymentProvider.organization_id == MpesaIntegration.organization_id,
                                PaymentProvider.tenant_id == MpesaIntegration.tenant_id))
    if search:
        query = query.filter(or_(Organization.name.ilike(f"%{search}%"),
                                 MpesaIntegration.id.ilike(f"%{search}%"),
                                 MpesaIntegration.tenant_id.ilike(f"%{search}%")))
    if environment:
        query = query.filter(MpesaIntegration.environment == environment)
    total = query.count()
    rows = query.order_by(MpesaIntegration.created_at.desc(), MpesaIntegration.id).limit(limit).offset(offset).all()
    ids = [row[0].id for row in rows]
    services = session.query(MpesaServiceConfiguration).filter(MpesaServiceConfiguration.integration_id.in_(ids)).all() if ids else []
    callbacks = session.query(MpesaCallbackEndpoint).filter(MpesaCallbackEndpoint.integration_id.in_(ids)).all() if ids else []
    items = []
    for integration, organization, provider in rows:
        scope = (integration.id, integration.organization_id, integration.tenant_id)
        def in_scope(record):
            return (record.integration_id, record.organization_id, record.tenant_id) == scope
        credentials = provider.credentials if isinstance(provider.credentials, dict) else {}
        items.append({
            "id": integration.id, "tenant_id": integration.tenant_id,
            "organization_id": organization.id, "organization_name": organization.name,
            "environment": integration.environment, "account_type": integration.account_type,
            "shortcode_masked": f"••••{integration.shortcode[-2:]}",
            "status": integration.status, "credential_version": integration.credential_version,
            "credentials": {field: isinstance(credentials.get(field), dict) for field in
                            ("consumer_key", "consumer_secret", "callback_secret")},
            "connection_status": provider.connection_status,
            "connection_checked_at": instant(provider.connection_checked_at),
            "health_status": provider.health_status, "updated_at": instant(integration.updated_at),
            "services": [{"code": s.service_code, "enabled": s.enabled,
                          "configuration_status": s.configuration_status,
                          "authorization_status": s.authorization_status,
                          "verification_status": s.verification_status,
                          "operational_status": s.operational_status,
                          "last_verified_at": instant(s.last_verified_at),
                          "last_callback_at": instant(s.last_callback_at)} for s in services if in_scope(s)],
            # Callback URLs can contain authentication material. Show registration evidence only.
            "callbacks": [{"id": c.id, "service_code": c.service_code,
                           "callback_type": c.callback_type, "status": c.status,
                           "last_received_at": instant(c.last_received_at)} for c in callbacks if in_scope(c)],
        })
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def set_c2b_state(session: Session, *, integration_id: str, actor_id: str,
                  enabled: bool, reason: str, idempotency_key: str) -> dict:
    integration = session.query(MpesaIntegration).filter_by(id=integration_id).with_for_update().one_or_none()
    if integration is None:
        raise HTTPException(404, detail={"error": "integration_not_found"})
    # Tenant and organization come from the persisted integration after platform authorization.
    key = "admin-mpesa:" + hashlib.sha256(f"{actor_id}:{idempotency_key}".encode()).hexdigest()
    details = {"enabled": enabled, "reason": reason, "organization_id": integration.organization_id}
    previous = session.query(ActionAuditEntry).filter_by(tenant_id=integration.tenant_id, idempotency_key=key).one_or_none()
    if previous is not None:
        if previous.resource_id != integration_id or previous.details != details:
            raise HTTPException(409, detail={"error": "idempotency_conflict"})
        return {"integration_id": integration_id, "enabled": enabled, "replayed": True}
    service = session.query(MpesaServiceConfiguration).filter_by(
        integration_id=integration.id, tenant_id=integration.tenant_id,
        organization_id=integration.organization_id, service_code="C2B",
    ).with_for_update().one_or_none()
    if service is None:
        raise HTTPException(409, detail={"error": "c2b_not_configured"})
    if enabled and not (service.requirement_status == "DETECTED"
                        and service.configuration_status == "CONFIGURED"
                        and service.authorization_status == "VERIFIED"
                        and service.verification_status == "VERIFIED"):
        raise HTTPException(409, detail={"error": "service_not_verified"})
    service.enabled = enabled
    service.operational_status = "ENABLED" if enabled else "DISABLED"
    service.updated_at = datetime.now(UTC)
    persist_audit_event(session, ActionAuditRecord(
        tenant_id=integration.tenant_id, actor=actor_id, actor_id=actor_id,
        actor_type="user", action="platform_admin.mpesa_c2b_updated", category="configuration",
        outcome="success", resource_type="mpesa_integration", resource_id=integration.id,
        idempotency_key=key, details=details,
    ))
    session.commit()
    return {"integration_id": integration_id, "enabled": enabled, "replayed": False}
