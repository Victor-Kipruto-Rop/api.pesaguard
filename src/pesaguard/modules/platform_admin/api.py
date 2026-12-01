"""Read-only, platform-authorized API resources for the Super Admin console."""

from __future__ import annotations

import logging
from collections.abc import Generator
from datetime import UTC, datetime, time
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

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
)

logger = logging.getLogger("pesaguard.admin_api")
router = APIRouter(prefix="/api/v1/admin", tags=["Platform administration"])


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
        or "platform-admin" not in roles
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
    return principal


def get_admin_session() -> Generator[Session, None, None]:
    """Use the shared dashboard session factory and its read-only routing policy."""
    from pesaguard_backend_pipeline.api.dashboard_app import SessionLocal

    session = SessionLocal(read_only=True)
    try:
        yield session
    finally:
        session.close()


AdminPrincipal = Annotated[User, Depends(require_platform_admin)]
AdminSession = Annotated[Session, Depends(get_admin_session)]


def _count(session: Session, model, *filters) -> int:
    query = session.query(func.count(model.id))
    if filters:
        query = query.filter(*filters)
    return int(query.scalar() or 0)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


@router.get("/session")
def admin_session(principal: AdminPrincipal) -> dict:
    return {
        "id": principal.user_id,
        "username": principal.username,
        "role": "platform-admin",
    }


@router.get("/overview")
def admin_overview(
    principal: AdminPrincipal,
    session: AdminSession,
) -> dict:
    del principal
    now = datetime.now(UTC)
    today_start = datetime.combine(now.date(), time.min, tzinfo=UTC)
    pending_states = ("SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED")

    transaction_today = _count(session, Transaction, Transaction.created_at >= today_start)
    return {
        "as_of": now.isoformat(),
        "organizations": {
            "total": _count(session, Organization),
            "active": _count(session, Organization, Organization.status == "active"),
            "pending_onboarding": _count(
                session,
                OnboardingSubmission,
                OnboardingSubmission.application_status.in_(pending_states),
            ),
        },
        "transactions": {
            "total": _count(session, Transaction),
            "today": transaction_today,
        },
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
    if normalized_status:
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
    }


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
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    del principal
    query = session.query(Transaction)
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
        query.order_by(Transaction.created_at.desc(), Transaction.id.asc())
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
                "amount": str(row.trans_amount),
                "currency": row.currency,
                "transaction_date": row.trans_time,
                "ingested_at": _iso(row.created_at),
                "status": row.status,
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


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
    total = int(session.query(func.count(AuditEvent.id)).scalar() or 0)
    rows = (
        session.query(AuditEvent)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.asc())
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
                "resource_type": row.aggregate_type,
                "resource_id": row.aggregate_id,
                "actor": row.actor,
                "created_at": _iso(row.created_at),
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
