"""Platform-authorized API resources for the Super Admin console."""

from __future__ import annotations

import re
import logging
from collections.abc import Generator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, literal, or_, select, union_all
from sqlalchemy.orm import Session
from .analytics import processing_metrics, transaction_summary
from .mpesa import inventory as mpesa_inventory, set_c2b_state
from .transactions import channel_expression, transaction_detail

from pesaguard_backend_pipeline.auth_rbac import (
    AuthenticationUnavailable,
    AuthRBAC,
    User,
    parse_bearer_token,
)
from pesaguard_backend_pipeline.health import (
    build_health_payload,
    sanitize_health_payload,
)
from pesaguard_backend_pipeline.models import (
    AuditEvent,
    Discrepancy,
    FraudRiskAssessment,
    ImportJob,
    OnboardingSubmission,
    Organization,
    ReconciliationMatch,
    Transaction,
    UserIdentity,
    UserAccount,
)
from pesaguard_backend_pipeline.communications.email_catalog import (
    EMAIL_CATALOG,
    queue_catalog_email,
)
from pesaguard_backend_pipeline.communications.email_studio import (
    email_studio_catalog,
    email_studio_recipient_verified,
    email_studio_sample_content,
    email_studio_test_event_id,
    render_email_studio_preview,
)
from pesaguard_backend_pipeline.communications.email_preview import (
    email_template_preview_catalog,
    render_email_template_preview,
)
from pesaguard.modules.onboarding.formal_review import formal_review_eligible
from pesaguard.modules.audit.action_audit import (
    ActionAuditEntry,
    ActionAuditRecord,
    persist_audit_event,
)

logger = logging.getLogger("pesaguard.admin_api")
router = APIRouter(prefix="/api/v1/admin", tags=["Platform administration"])
_EMAIL_STUDIO_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


def require_platform_admin(
    authorization: str | None = Header(default=None),
) -> User:
    """Require a live user session with the explicit global platform permission."""
    token = parse_bearer_token(authorization or "")
    if token is None:
        raise HTTPException(status_code=401, detail={"error": "authentication_required"})

    try:
        principal = AuthRBAC.verify_token(token)
    except AuthenticationUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "authentication_unavailable"},
        ) from exc

    if principal is None:
        raise HTTPException(status_code=401, detail={"error": "session_expired"})

    roles = {
        AuthRBAC.normalize_role_name(role)
        for role in principal.roles
    }
    if (
        principal.principal_type != "user"
        or "super-admin" not in roles
    ):
        logger.warning("Platform admin access denied")
        raise HTTPException(status_code=403, detail={"error": "platform_admin_required"})

    try:
        permitted = AuthRBAC.check_permission(principal, "manage:all_tenants")
    except AuthenticationUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "authorization_unavailable"},
        ) from exc
    if not permitted:
        logger.warning("Platform admin permission denied")
        raise HTTPException(status_code=403, detail={"error": "platform_admin_required"})
    try:
        mfa_verified = AuthRBAC.has_verified_mfa_session(principal)
    except AuthenticationUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "authentication_unavailable"},
        ) from exc
    if not mfa_verified:
        logger.warning("Platform admin request denied because session MFA is not verified")
        raise HTTPException(status_code=403, detail={"error": "admin_mfa_required"})
    return principal


def get_admin_session() -> Generator[Session, None, None]:
    """Use the shared dashboard session factory and its read-only routing policy."""
    from pesaguard_backend_pipeline.api.dashboard_app import SessionLocal

    session = SessionLocal(read_only=True)
    try:
        yield session
    finally:
        session.close()


def get_email_studio_write_session() -> Generator[Session, None, None]:
    """Use the primary database for durable test-send outbox writes."""
    from pesaguard_backend_pipeline.api.dashboard_app import SessionLocal

    session = SessionLocal(read_only=False)
    try:
        yield session
    finally:
        session.close()


AdminPrincipal = Annotated[User, Depends(require_platform_admin)]
AdminSession = Annotated[Session, Depends(get_admin_session)]
EmailStudioWriteSession = Annotated[Session, Depends(get_email_studio_write_session)]


class DeveloperTicketResolution(BaseModel):
    note: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=500)


@router.get("/developer/{resource}")
def admin_developer_directory(
    resource: str,
    principal: AdminPrincipal,
    page: int = Query(default=0, ge=0),
    pageSize: int = Query(default=25, ge=1, le=100),
) -> dict:
    """Read the independent developer service through a short-lived operator token."""
    from .developer_bridge import read_developer_resource

    return read_developer_resource(principal, resource, page, pageSize)


@router.post("/developer/support-tickets/{ticket_id}/resolve")
def admin_resolve_developer_ticket(
    ticket_id: str, action: DeveloperTicketResolution, principal: AdminPrincipal,
) -> dict:
    """Resolve a developer support request with a recorded operator reason."""
    from .developer_bridge import resolve_developer_ticket

    return resolve_developer_ticket(principal, ticket_id, action.note, action.reason)


@router.get("/mpesa/integrations")
def admin_mpesa_integrations(
    principal: AdminPrincipal, session: AdminSession, response: Response,
    search: str = Query(default="", max_length=128),
    environment: str = Query(default="", pattern="^(sandbox|production)?$"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    return mpesa_inventory(session, search=search.strip(), environment=environment, limit=limit, offset=offset)


@router.post("/mpesa/integrations/{integration_id}/c2b")
def admin_mpesa_c2b(
    payload: dict, principal: AdminPrincipal, session: EmailStudioWriteSession,
    response: Response, integration_id: str = Path(min_length=1, max_length=64),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    if (set(payload) != {"enabled", "reason"} or type(payload.get("enabled")) is not bool
            or not isinstance(payload.get("reason"), str)
            or not 10 <= len(payload["reason"].strip()) <= 500
            or not idempotency_key or not _EMAIL_STUDIO_IDEMPOTENCY_KEY.fullmatch(idempotency_key)):
        raise HTTPException(400, detail={"error": "invalid_integration_action"})
    try:
        return set_c2b_state(session, integration_id=integration_id, actor_id=principal.user_id,
                             enabled=payload["enabled"], reason=payload["reason"].strip(),
                             idempotency_key=idempotency_key)
    except Exception:
        session.rollback()
        raise


@router.get("/email-studio/catalog")
def admin_email_studio_catalog(
    principal: AdminPrincipal,
    session: AdminSession,
    response: Response,
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    catalog_payload = email_studio_catalog()
    catalog_payload["recipient_verified"] = email_studio_recipient_verified(
        session,
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
    )
    return catalog_payload


@router.post("/email-studio/preview")
def admin_email_studio_preview(
    payload: dict,
    principal: AdminPrincipal,
    response: Response,
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    if set(payload) != {"key"} or not isinstance(payload.get("key"), str):
        raise HTTPException(status_code=400, detail={"error": "invalid_email_studio_request"})
    try:
        return render_email_studio_preview(
            payload["key"],
            recipient_name=principal.username or "Platform administrator",
        )
    except ValueError as exc:
        status_code = 404 if payload["key"] not in EMAIL_CATALOG else 400
        raise HTTPException(
            status_code=status_code,
            detail={"error": "email_preview_unavailable", "message": str(exc)},
        ) from exc


@router.get("/email-templates/catalog")
def admin_email_template_preview_catalog(
    principal: AdminPrincipal,
    response: Response,
) -> dict:
    del principal
    response.headers["Cache-Control"] = "no-store"
    return email_template_preview_catalog()


@router.get("/email-templates/{template_key}/preview")
def admin_email_template_preview(
    principal: AdminPrincipal,
    response: Response,
    template_key: str = Path(min_length=1, max_length=128),
) -> dict:
    del principal
    response.headers["Cache-Control"] = "no-store"
    if template_key not in EMAIL_CATALOG:
        raise HTTPException(
            status_code=404,
            detail={"error": "email_template_not_found"},
        )
    try:
        preview = render_email_template_preview(template_key)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "email_preview_render_failed",
                "message": str(exc),
            },
        ) from exc
    return preview


@router.post("/email-studio/test-send")
def admin_email_studio_test_send(
    payload: dict,
    principal: AdminPrincipal,
    session: EmailStudioWriteSession,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    normalized_key = (idempotency_key or "").strip()
    reason_value = payload.get("reason")
    reason = reason_value.strip() if isinstance(reason_value, str) else ""
    if (
        set(payload) != {"key", "reason"}
        or not isinstance(payload.get("key"), str)
        or not 8 <= len(reason) <= 512
        or not _EMAIL_STUDIO_IDEMPOTENCY_KEY.fullmatch(normalized_key)
    ):
        raise HTTPException(status_code=400, detail={"error": "invalid_email_studio_request"})
    template = EMAIL_CATALOG.get(payload["key"])
    if template is None:
        raise HTTPException(status_code=404, detail={"error": "email_template_not_found"})
    if template.secure_existing_flow or template.feature_gate is not None:
        raise HTTPException(status_code=409, detail={"error": "email_template_cannot_be_test_sent"})

    identity = session.query(UserIdentity).filter_by(
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
    ).one_or_none()
    if (
        identity is None
        or identity.email_verified is not True
        or not isinstance(identity.email, str)
        or identity.status in {"DELETED", "DEACTIVATED", "SUSPENDED", "LOCKED"}
    ):
        raise HTTPException(status_code=403, detail={"error": "verified_account_email_required"})

    try:
        details, template_variables = email_studio_sample_content(payload["key"])
        event_id = email_studio_test_event_id(
            principal.tenant_id,
            principal.user_id,
            normalized_key,
        )
        queued = queue_catalog_email(
            session,
            key=payload["key"],
            tenant_id=principal.tenant_id,
            recipient_user_id=principal.user_id,
            event_id=event_id,
            details=details,
            template_variables=template_variables,
            event_timestamp=datetime.now(UTC),
            test_mode=True,
        )
    except ValueError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail={"error": "email_test_send_unavailable"},
        ) from exc
    if queued is None:
        session.rollback()
        raise HTTPException(status_code=409, detail={"error": "email_preference_blocks_test_send"})
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            actor_id=principal.user_id,
            actor_type="user",
            action="platform_admin.email_test_send_queued",
            category="operations",
            resource_type="email_template",
            resource_id=payload["key"],
            idempotency_key=f"platform-admin-email-test:{event_id}",
            details={
                "reason": reason,
                "test_event_id": event_id,
            },
        ),
    )
    session.commit()
    return {
        "status": "queued",
        "message": "Test email queued for delivery. Queue acceptance does not confirm delivery.",
    }


def _count(session: Session, model, *filters) -> int:
    query = session.query(func.count(model.id))
    if filters:
        query = query.filter(*filters)
    return int(query.scalar() or 0)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _admin_activity_detail_summary(value: object) -> dict[str, str | int | bool]:
    if not isinstance(value, dict):
        return {}
    summary: dict[str, str | int | bool] = {}
    for key in (
        "action",
        "reason",
        "previous_status",
        "new_status",
        "decision",
        "lifecycle_event_id",
        "application_reference",
        "request_reference",
    ):
        item = value.get(key)
        if isinstance(item, str) and item.strip():
            summary[key] = item.strip()[:512]
        elif isinstance(item, (int, bool)):
            summary[key] = item
    return summary


@router.get("/session")
def admin_session(principal: AdminPrincipal) -> dict:
    return {
        "id": principal.user_id,
        "username": principal.username,
        "role": "super-admin",
    }


@router.get("/overview")
def admin_overview(
    principal: AdminPrincipal,
    session: AdminSession,
) -> dict:
    del principal
    now = datetime.now(UTC)
    pending_states = ("SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED")

    return {
        "as_of": now.isoformat(),
        "organizations": {
            "total": _count(session, Organization),
            "active": _count(session, Organization, Organization.status == "active"),
            "pending_onboarding": _count(
                session,
                OnboardingSubmission,
                and_(OnboardingSubmission.application_status.in_(pending_states), formal_review_eligible()),
            ),
        },
        "transactions": transaction_summary(session, now),
        "reconciliation": {
            "runs": _count(session, ReconciliationMatch),
        },
        "exceptions": {
            "open": _count(session, Discrepancy, Discrepancy.resolved.is_(False)),
        },
        "risk": {
            "high_or_critical_assessments": _count(
                session,
                FraudRiskAssessment,
                FraudRiskAssessment.risk_level.in_(("HIGH", "CRITICAL")),
            ),
        },
        "ingestion": {
            "failed_jobs": _count(session, ImportJob, ImportJob.status == "failed"),
        },
    }


@router.get("/performance")
def admin_performance(
    principal: AdminPrincipal,
    session: AdminSession,
    days: int = Query(default=30, ge=1, le=90),
) -> dict:
    del principal
    return processing_metrics(session, datetime.now(UTC), days)


@router.get("/organizations")
def admin_organizations(
    principal: AdminPrincipal,
    session: AdminSession,
    search: str = Query(default="", max_length=100),
    status: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(Organization)
    normalized_search = search.strip()
    if normalized_search:
        pattern = f"%{normalized_search}%"
        query = query.filter(
            or_(
                Organization.name.ilike(pattern),
                Organization.slug.ilike(pattern),
                Organization.id.ilike(pattern),
            )
        )
    normalized_status = status.strip().lower() if status else ""
    if normalized_status == "pending":
        query = query.filter(
            func.lower(Organization.status).in_((
                "pending",
                "pending_verification",
                "pending_approval",
                "pending_provisioning",
            )),
        )
    elif normalized_status:
        query = query.filter(func.lower(Organization.status) == normalized_status)

    total = int(query.with_entities(func.count(Organization.id)).scalar() or 0)
    rows = (
        query.order_by(Organization.created_at.desc(), Organization.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "name": row.name,
                "slug": row.slug,
                "status": row.status,
                "onboarding_method": row.onboarding_method,
                "created_at": _iso(row.created_at),
                "updated_at": _iso(row.updated_at),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
        "status_filter": normalized_status or None,
    }


@router.get("/users")
def admin_users(
    principal: AdminPrincipal,
    session: AdminSession,
    search: str = Query(default="", max_length=100),
    status: str | None = Query(default=None, max_length=32),
    administrators: bool = False,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(UserAccount)
    if search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(or_(UserAccount.username.ilike(pattern), UserAccount.canonical_email.ilike(pattern), UserAccount.id.ilike(pattern)))
    if status:
        if status not in {"pending_verification", "active", "locked", "suspended", "disabled", "deactivated", "deletion_pending", "deleted"}:
            raise HTTPException(status_code=422, detail={"error": "invalid_account_status"})
        query = query.filter(UserAccount.status == status)
    if administrators:
        if session.get_bind().dialect.name == "postgresql":
            roles = func.json_array_elements_text(UserAccount.roles).table_valued("value").render_derived()
        else:
            roles = func.json_each(UserAccount.roles).table_valued("value")
        normalized = func.lower(func.replace(func.replace(func.replace(func.trim(roles.c.value), " ", "-"), "_", "-"), "/", "-"))
        aliases = {"owner", "super-admin"} | {name.replace("_", "-") for name, role in AuthRBAC.ROLE_ALIASES.items() if role in {"owner", "super-admin"}}
        query = query.filter(select(literal(1)).select_from(roles).where(normalized.in_(aliases)).exists())
    total = query.count()
    accounts = query.order_by(UserAccount.created_at.desc(), UserAccount.id).offset(offset).limit(limit).all()
    return {
        "items": [{
            "id": account.id, "tenant_id": account.tenant_id, "username": account.username,
            "email": account.canonical_email or account.email, "status": account.status,
            "roles": sorted({AuthRBAC.normalize_role_name(role) or "auditor" for role in (account.roles or [])}) or ["auditor"],
            "email_verified": (account.attributes or {}).get("email_verified") is True,
            "onboarding_completed": (account.attributes or {}).get("onboarding_completed") is True,
            "mfa_enabled": account.mfa_enabled, "created_at": _iso(account.created_at),
        } for account in accounts],
        "total": total, "limit": limit, "offset": offset,
    }


@router.get("/roles")
def admin_roles(principal: AdminPrincipal) -> dict:
    del principal
    return {"items": [{"name": role, "scope": "platform" if role == "super-admin" else "tenant",
                       "permissions": sorted(set(permissions))}
                      for role, permissions in AuthRBAC.ROLE_PERMISSIONS.items()]}


@router.get("/organizations/{organization_id}")
def admin_organization_detail(
    principal: AdminPrincipal,
    session: AdminSession,
    organization_id: str = Path(min_length=1, max_length=128),
) -> dict:
    del principal
    organization = (
        session.query(Organization)
        .filter(Organization.id == organization_id)
        .one_or_none()
    )
    if organization is None:
        raise HTTPException(status_code=404, detail={"error": "organization_not_found"})

    return {
        "id": organization.id,
        "tenant_id": organization.tenant_id,
        "name": organization.name,
        "slug": organization.slug,
        "status": organization.status,
        "onboarding_method": organization.onboarding_method,
        "created_at": _iso(organization.created_at),
        "updated_at": _iso(organization.updated_at),
        "activity": {
            "transactions": _count(
                session,
                Transaction,
                Transaction.tenant_id == organization.tenant_id,
            ),
            "reconciliation_records": _count(
                session,
                ReconciliationMatch,
                ReconciliationMatch.tenant_id == organization.tenant_id,
            ),
            "open_exceptions": _count(
                session,
                Discrepancy,
                Discrepancy.tenant_id == organization.tenant_id,
                Discrepancy.resolved.is_(False),
            ),
        },
    }


@router.get("/onboarding")
def admin_onboarding(
    principal: AdminPrincipal,
    session: AdminSession,
    search: str = Query(default="", max_length=100),
    status: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = (
        session.query(OnboardingSubmission, Organization.name)
        .join(
            Organization,
            and_(
                Organization.id == OnboardingSubmission.organization_id,
                Organization.tenant_id == OnboardingSubmission.tenant_id,
            ),
        )
    )
    query = query.filter(formal_review_eligible())
    normalized_search = search.strip()
    if normalized_search:
        pattern = f"%{normalized_search}%"
        query = query.filter(
            or_(
                OnboardingSubmission.application_reference.ilike(pattern),
                Organization.name.ilike(pattern),
            )
        )
    normalized_status = status.strip().upper() if status else ""
    if normalized_status:
        query = query.filter(
            func.upper(OnboardingSubmission.application_status) == normalized_status
        )
    total = int(
        query.with_entities(func.count(OnboardingSubmission.id)).scalar() or 0
    )
    rows = (
        query.order_by(
            OnboardingSubmission.updated_at.desc(),
            OnboardingSubmission.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": submission.id,
                "reference": submission.application_reference,
                "organization_id": submission.organization_id,
                "organization_name": organization_name,
                "tenant_id": submission.tenant_id,
                "submitted_at": _iso(submission.submitted_at),
                "updated_at": _iso(submission.updated_at),
                "method": submission.onboarding_method,
                "status": submission.application_status,
                "verification_status": submission.organization_verification_status,
                "assigned_reviewer_id": submission.assigned_reviewer_id,
            }
            for submission, organization_name in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/transactions")
def admin_transactions(
    principal: AdminPrincipal,
    session: AdminSession,
    search: str = Query(default="", max_length=120),
    tenant_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=32),
    channel: str = Query(default="", pattern="^(C2B|B2C|B2B|STK_PUSH|REVERSAL|UNCLASSIFIED)?$"),
    failures: bool = Query(default=False),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    channel_value = channel_expression()
    query = session.query(Transaction)
    if channel:
        query = query.filter(channel_value == channel)
    if failures:
        query = query.filter(Transaction.status.in_(["FAILED", "REJECTED"]))
    normalized_tenant = tenant_id.strip() if tenant_id else ""
    if normalized_tenant:
        query = query.filter(Transaction.tenant_id == normalized_tenant)
    normalized_status = status.strip().upper() if status else ""
    if normalized_status:
        query = query.filter(func.upper(Transaction.status) == normalized_status)
    normalized_search = search.strip()
    if normalized_search:
        pattern = f"%{normalized_search}%"
        query = query.filter(
            or_(
                Transaction.trans_id.ilike(pattern),
                Transaction.provider_transaction_id.ilike(pattern),
                Transaction.external_reference.ilike(pattern),
            )
        )

    total = int(query.with_entities(func.count(Transaction.id)).scalar() or 0)
    rows = (
        query.add_columns(channel_value.label("channel")).order_by(Transaction.created_at.desc(), Transaction.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "reference": row.trans_id,
                "provider_reference": row.provider_transaction_id,
                "tenant_id": row.tenant_id,
                "source": row.provider,
                "channel": row_channel,
                "amount": str(row.trans_amount),
                "currency": row.currency,
                "transaction_date": row.trans_time,
                "ingested_at": _iso(row.created_at),
                "status": row.status,
            }
            for row, row_channel in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/transactions/{transaction_id}")
def admin_transaction_detail(
    principal: AdminPrincipal, session: AdminSession, response: Response,
    transaction_id: str = Path(min_length=1, max_length=128),
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    return transaction_detail(session, transaction_id)


@router.get("/reconciliation")
def admin_reconciliation(
    principal: AdminPrincipal,
    session: AdminSession,
    tenant_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(ReconciliationMatch)
    if tenant_id and tenant_id.strip():
        query = query.filter(ReconciliationMatch.tenant_id == tenant_id.strip())
    if status and status.strip():
        query = query.filter(
            func.upper(ReconciliationMatch.status) == status.strip().upper()
        )
    total = int(query.with_entities(func.count(ReconciliationMatch.id)).scalar() or 0)
    rows = (
        query.order_by(
            ReconciliationMatch.created_at.desc(),
            ReconciliationMatch.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "transaction_id": row.transaction_id,
                "status": row.status,
                "match_score": str(row.match_score),
                "processing_latency_ms": str(row.processing_latency_ms),
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/exceptions")
def admin_exceptions(
    principal: AdminPrincipal,
    session: AdminSession,
    search: str = Query(default="", max_length=120),
    tenant_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(Discrepancy)
    normalized_search = search.strip()
    if normalized_search:
        pattern = f"%{normalized_search}%"
        query = query.filter(
            or_(
                Discrepancy.id.ilike(pattern),
                Discrepancy.trans_id.ilike(pattern),
                Discrepancy.anomaly_type.ilike(pattern),
            )
        )
    if tenant_id and tenant_id.strip():
        query = query.filter(Discrepancy.tenant_id == tenant_id.strip())
    if status and status.strip():
        query = query.filter(func.lower(Discrepancy.status) == status.strip().lower())
    if severity and severity.strip():
        query = query.filter(
            func.lower(Discrepancy.severity) == severity.strip().lower()
        )
    total = int(query.with_entities(func.count(Discrepancy.id)).scalar() or 0)
    rows = (
        query.order_by(Discrepancy.detected_at.desc(), Discrepancy.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "transaction_reference": row.trans_id,
                "category": row.anomaly_type,
                "status": row.status,
                "severity": row.severity,
                "resolved": bool(row.resolved),
                "detected_at": _iso(row.detected_at),
                "assignee": row.assignee,
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/risk")
def admin_risk(
    principal: AdminPrincipal,
    session: AdminSession,
    tenant_id: str | None = Query(default=None, max_length=128),
    risk_level: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(FraudRiskAssessment)
    if tenant_id and tenant_id.strip():
        query = query.filter(FraudRiskAssessment.tenant_id == tenant_id.strip())
    if risk_level and risk_level.strip():
        query = query.filter(
            func.upper(FraudRiskAssessment.risk_level) == risk_level.strip().upper()
        )
    total = int(
        query.with_entities(func.count(FraudRiskAssessment.id)).scalar() or 0
    )
    rows = (
        query.order_by(
            FraudRiskAssessment.created_at.desc(),
            FraudRiskAssessment.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "transaction_id": row.transaction_id,
                "risk_score": str(row.risk_score),
                "risk_level": row.risk_level,
                "action": row.action,
                "reason_codes": row.reason_codes or [],
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/ingestion")
def admin_ingestion(
    principal: AdminPrincipal,
    session: AdminSession,
    tenant_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(ImportJob)
    if tenant_id and tenant_id.strip():
        query = query.filter(ImportJob.tenant_id == tenant_id.strip())
    if status and status.strip():
        query = query.filter(func.lower(ImportJob.status) == status.strip().lower())
    total = int(query.with_entities(func.count(ImportJob.id)).scalar() or 0)
    rows = (
        query.order_by(ImportJob.created_at.desc(), ImportJob.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "source": row.source,
                "file_format": row.file_format,
                "status": row.status,
                "records_received": row.records_received,
                "records_valid": row.records_valid,
                "records_failed": row.records_failed,
                "created_at": _iso(row.created_at),
                "completed_at": _iso(row.completed_at),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/search")
def admin_search(
    principal: AdminPrincipal,
    session: AdminSession,
    query_text: str = Query(min_length=2, max_length=120, alias="q"),
) -> dict:
    del principal
    pattern = f"%{query_text.strip()}%"
    organizations = (
        session.query(Organization)
        .filter(
            or_(
                Organization.name.ilike(pattern),
                Organization.slug.ilike(pattern),
                Organization.id.ilike(pattern),
            )
        )
        .order_by(Organization.name.asc(), Organization.id.asc())
        .limit(5)
        .all()
    )
    transactions = (
        session.query(Transaction)
        .filter(
            or_(
                Transaction.trans_id.ilike(pattern),
                Transaction.provider_transaction_id.ilike(pattern),
                Transaction.external_reference.ilike(pattern),
            )
        )
        .order_by(Transaction.created_at.desc(), Transaction.id.asc())
        .limit(5)
        .all()
    )
    exceptions = (
        session.query(Discrepancy)
        .filter(
            or_(
                Discrepancy.id.ilike(pattern),
                Discrepancy.trans_id.ilike(pattern),
            )
        )
        .order_by(Discrepancy.detected_at.desc(), Discrepancy.id.asc())
        .limit(5)
        .all()
    )
    return {
        "groups": [
            {
                "type": "organizations",
                "items": [
                    {
                        "id": row.id,
                        "title": row.name,
                        "subtitle": f"{row.status} · {row.tenant_id}",
                    }
                    for row in organizations
                ],
            },
            {
                "type": "transactions",
                "items": [
                    {
                        "id": row.id,
                        "title": row.trans_id,
                        "subtitle": f"{row.status} · {row.tenant_id}",
                    }
                    for row in transactions
                ],
            },
            {
                "type": "exceptions",
                "items": [
                    {
                        "id": row.id,
                        "title": row.id,
                        "subtitle": f"{row.severity} · {row.tenant_id}",
                    }
                    for row in exceptions
                ],
            },
        ]
    }


@router.get("/activity")
def admin_activity(
    principal: AdminPrincipal,
    session: AdminSession,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    action_audits = session.query(
        ActionAuditEntry.id.label("id"),
        ActionAuditEntry.tenant_id.label("tenant_id"),
        ActionAuditEntry.action.label("event_type"),
        ActionAuditEntry.resource_type.label("resource_type"),
        ActionAuditEntry.resource_id.label("resource_id"),
        ActionAuditEntry.actor.label("actor"),
        ActionAuditEntry.created_at.label("created_at"),
        ActionAuditEntry.outcome.label("outcome"),
        ActionAuditEntry.severity.label("severity"),
        ActionAuditEntry.details.label("details"),
    )
    business_audits = session.query(
        AuditEvent.id.label("id"),
        AuditEvent.tenant_id.label("tenant_id"),
        AuditEvent.event_type.label("event_type"),
        AuditEvent.aggregate_type.label("resource_type"),
        AuditEvent.aggregate_id.label("resource_id"),
        AuditEvent.actor.label("actor"),
        AuditEvent.created_at.label("created_at"),
        literal("success").label("outcome"),
        literal("info").label("severity"),
        literal(None).label("details"),
    )
    activity = union_all(action_audits, business_audits).subquery()
    total = int(session.query(func.count()).select_from(activity).scalar() or 0)
    rows = (
        session.query(activity)
        .order_by(activity.c.created_at.desc(), activity.c.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "event_type": row.event_type,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "actor": row.actor,
                "created_at": _iso(row.created_at),
                "outcome": row.outcome,
                "severity": row.severity,
                "details": _admin_activity_detail_summary(row.details),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/services")
def admin_services(principal: AdminPrincipal) -> dict:
    del principal
    return sanitize_health_payload(build_health_payload())
