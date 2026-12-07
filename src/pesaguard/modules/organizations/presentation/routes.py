from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import re
from typing import Any, Dict, Optional
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Blueprint, Flask, current_app, has_app_context, jsonify, request
from auth_rbac import get_current_user, require_auth
from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.modules.organizations.application.service import (
    DuplicateOrganization,
    OrganizationOwnerNotFound,
    TenantOrganizationService,
)
from pesaguard_backend_pipeline.models import (
    Department,
    Organization,
    OrganizationApproval,
    OrganizationMembership,
    TenantLifecycleEvent,
    Team,
    UserAccount,
)

bp = Blueprint("tenant_org_routes", __name__, url_prefix="/api/v1")
_SESSION_FACTORY_EXTENSION = "pesaguard.organizations.session_factory"
_EDITABLE_ORGANIZATION_SETTINGS = {
    "organization_logo",
    "logo_url",
    "time_zone",
    "currency",
    "date_format",
    "contact_email",
    "daily_digest",
    "exception_alerts",
}


def configure_organization_session_factory(
    app: Flask,
    session_factory: Callable[[], Any],
) -> None:
    app.extensions[_SESSION_FACTORY_EXTENSION] = session_factory


def _resolve_session_factory() -> Callable[[], Any]:
    if not has_app_context():
        raise RuntimeError("Organization routes require an application context")
    session_factory = current_app.extensions.get(_SESSION_FACTORY_EXTENSION)
    if session_factory is None:
        raise RuntimeError("The organization session factory is not configured")
    return session_factory


def _get_service() -> TenantOrganizationService:
    return TenantOrganizationService(session_factory=_resolve_session_factory())


def _tenant_scope() -> Optional[str]:
    user = get_current_user()
    if user and getattr(user, "tenant_id", None):
        return str(user.tenant_id)
    raise PermissionError("authenticated tenant context is required")


def _record_organization_audit(
    session: Any,
    *,
    tenant_id: str,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Dict[str, Any],
) -> None:
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor_id,
            actor_id=actor_id,
            actor_type="user",
            action=action,
            category="compliance" if resource_type == "organization_approval" else "configuration",
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request.headers.get("X-Request-ID", "").strip()[:128] or None,
            details=details,
        ),
    )


@bp.route("/organizations", methods=["GET"])
@require_auth("read:settings")
def list_organizations():
    tenant_id = _tenant_scope()
    session = _resolve_session_factory()()
    try:
        rows = session.query(Organization).filter_by(tenant_id=tenant_id).all()
        return jsonify({"items": [{
            "id": row.id,
            "tenant_id": row.tenant_id,
            "name": row.name,
            "slug": row.slug,
            "owner_user_id": row.owner_user_id,
            "status": row.status,
            "settings": row.settings,
            "logo_url": (
                (
                    row.settings.get("logo_url")
                    or row.settings.get("organization_logo")
                )
                if isinstance(row.settings, dict)
                else None
            ),
        } for row in rows]}), 200
    finally:
        session.close()


@bp.route("/organizations", methods=["POST"])
@require_auth("manage:organizations")
def create_organization():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) - {"name", "owner_user_id", "settings"}:
        return jsonify({"error": "invalid_organization_request"}), 400
    tenant_id = _tenant_scope()
    name = payload.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 160:
        return jsonify({"error": "invalid_organization_name"}), 400
    owner_user_id = payload.get("owner_user_id")
    if owner_user_id is None:
        owner_user_id = str(get_current_user().user_id)
    elif not isinstance(owner_user_id, str) or not owner_user_id.strip():
        return jsonify({"error": "invalid_owner"}), 400
    settings = payload.get("settings", {})
    if not isinstance(settings, dict) or set(settings) - _EDITABLE_ORGANIZATION_SETTINGS:
        return jsonify({"error": "invalid_organization_settings"}), 400
    session = _resolve_session_factory()()
    try:
        owner = session.query(UserAccount.id).filter_by(
            id=owner_user_id.strip(),
            tenant_id=tenant_id,
            status="active",
        ).first()
        if owner is None:
            return jsonify({"error": "owner_not_found"}), 404
    finally:
        session.close()
    try:
        organization = _get_service().create_organization(
            name=name.strip(),
            tenant_id=tenant_id,
            owner_user_id=owner_user_id.strip(),
            requested_by_user_id=str(get_current_user().user_id),
            settings=settings,
        )
    except OrganizationOwnerNotFound:
        return jsonify({"error": "owner_not_found_or_not_ready"}), 409
    except DuplicateOrganization:
        return jsonify({"error": "organization_already_exists"}), 409
    session = _resolve_session_factory()()
    try:
        approval = session.query(OrganizationApproval).filter_by(
            tenant_id=tenant_id,
            organization_id=organization["id"],
            request_type="create",
            requested_by=str(get_current_user().user_id),
        ).order_by(OrganizationApproval.created_at.desc()).first()
        if approval is None:
            return jsonify({"error": "organization_approval_unavailable"}), 503
        organization["approval_id"] = approval.id
    finally:
        session.close()
    return jsonify({
        "status": "pending_approval",
        "organization": organization,
        "message": "The organization is a draft and cannot access production workspaces until independently approved.",
    }), 202


@bp.get("/organizations/<organization_id>")
@require_auth("read:settings")
def organization_detail(organization_id: str):
    session = _resolve_session_factory()()
    try:
        org = session.query(Organization).filter_by(id=organization_id, tenant_id=_tenant_scope()).first()
        if org is None:
            return jsonify({"error": "not_found"}), 404
        return jsonify({
            "id": org.id,
            "tenant_id": org.tenant_id,
            "name": org.name,
            "slug": org.slug,
            "settings": org.settings,
            "status": org.status,
            "logo_url": (
                (org.settings or {}).get("logo_url")
                or (org.settings or {}).get("organization_logo")
            ) if isinstance(org.settings, dict) else None,
        }), 200
    finally:
        session.close()


@bp.patch("/organizations/<organization_id>")
@require_auth("manage:organizations")
def update_organization_detail(organization_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload or set(payload) - {"name", "settings"}:
        return jsonify({"error": "invalid_organization_update"}), 400
    if "name" in payload and (
        not isinstance(payload["name"], str)
        or not payload["name"].strip()
        or len(payload["name"].strip()) > 160
    ):
        return jsonify({"error": "invalid_organization_name"}), 400
    settings_update = payload.get("settings", {})
    if not isinstance(settings_update, dict) or set(settings_update) - _EDITABLE_ORGANIZATION_SETTINGS:
        return jsonify({"error": "invalid_organization_settings"}), 400
    settings_update = dict(settings_update)
    if "time_zone" in settings_update:
        time_zone = settings_update["time_zone"]
        if not isinstance(time_zone, str) or not time_zone.strip() or len(time_zone) > 64:
            return jsonify({"error": "invalid_organization_settings"}), 400
        try:
            ZoneInfo(time_zone.strip())
        except (ValueError, ZoneInfoNotFoundError):
            return jsonify({"error": "invalid_organization_settings"}), 400
        settings_update["time_zone"] = time_zone.strip()
    if "currency" in settings_update:
        currency = settings_update["currency"]
        if not isinstance(currency, str) or currency not in {"KES", "USD", "EUR"}:
            return jsonify({"error": "invalid_organization_settings"}), 400
    if "date_format" in settings_update:
        date_format = settings_update["date_format"]
        if not isinstance(date_format, str) or date_format not in {
            "DD MMM YYYY", "YYYY-MM-DD", "MM/DD/YYYY",
        }:
            return jsonify({"error": "invalid_organization_settings"}), 400
    if "contact_email" in settings_update:
        contact_email = settings_update["contact_email"]
        if not isinstance(contact_email, str) or len(contact_email.strip()) > 254:
            return jsonify({"error": "invalid_organization_settings"}), 400
        contact_email = contact_email.strip().lower()
        if contact_email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", contact_email):
            return jsonify({"error": "invalid_organization_settings"}), 400
        settings_update["contact_email"] = contact_email
    for key in ("daily_digest", "exception_alerts"):
        if key in settings_update and not isinstance(settings_update[key], bool):
            return jsonify({"error": "invalid_organization_settings"}), 400
    for key in ("organization_logo", "logo_url"):
        if key in settings_update:
            value = settings_update[key]
            if value is not None and (
                not isinstance(value, str)
                or len(value) > 2048
                or (value and not value.startswith(("https://", "http://")))
            ):
                return jsonify({"error": "invalid_organization_settings"}), 400
            settings_update[key] = value.strip() if isinstance(value, str) and value else None

    session = _resolve_session_factory()()
    try:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=_tenant_scope(),
        ).first()
        if organization is None:
            return jsonify({"error": "not_found"}), 404
        if "name" in payload:
            organization.name = payload["name"].strip()
        if "settings" in payload:
            organization.settings = {
                **(organization.settings if isinstance(organization.settings, dict) else {}),
                **settings_update,
            }
        actor_id = str(get_current_user().user_id)
        _record_organization_audit(
            session,
            tenant_id=organization.tenant_id,
            actor_id=actor_id,
            action="organization.updated",
            resource_type="organization",
            resource_id=organization.id,
            details={
                "changed_fields": sorted(payload.keys()),
                "reason": "Organization profile updated by an authorized administrator.",
            },
        )
        session.commit()
        settings = organization.settings if isinstance(organization.settings, dict) else {}
        return jsonify({"status": "updated", "organization": {
            "id": organization.id,
            "tenant_id": organization.tenant_id,
            "name": organization.name,
            "slug": organization.slug,
            "settings": settings,
            "status": organization.status,
            "logo_url": settings.get("logo_url") or settings.get("organization_logo"),
        }}), 200
    finally:
        session.close()


@bp.route("/organizations/<organization_id>/teams", methods=["GET", "POST"])
@require_auth("manage:teams")
def organization_teams(organization_id: str):
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        team = _get_service().create_team(
            organization_id,
            payload.get("name"),
            tenant_id=_tenant_scope(),
            actor_user_id=str(get_current_user().user_id),
        )
        return jsonify({"status": "created", "team": team}), 201

    session = _resolve_session_factory()()
    try:
        rows = session.query(Team).filter_by(organization_id=organization_id, tenant_id=_tenant_scope()).all()
        return jsonify({"items": [{
            "id": row.id,
            "tenant_id": row.tenant_id,
            "organization_id": row.organization_id,
            "name": row.name,
            "slug": row.slug,
        } for row in rows]}), 200
    finally:
        session.close()


@bp.route("/organizations/<organization_id>/departments", methods=["GET", "POST"])
@require_auth("manage:departments")
def organization_departments(organization_id: str):
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        department = _get_service().create_department(
            organization_id,
            payload.get("name"),
            team_id=payload.get("team_id"),
            tenant_id=_tenant_scope(),
            actor_user_id=str(get_current_user().user_id),
        )
        return jsonify({"status": "created", "department": department}), 201

    session = _resolve_session_factory()()
    try:
        rows = session.query(Department).filter_by(organization_id=organization_id, tenant_id=_tenant_scope()).all()
        return jsonify({"items": [{
            "id": row.id,
            "tenant_id": row.tenant_id,
            "organization_id": row.organization_id,
            "team_id": row.team_id,
            "name": row.name,
            "slug": row.slug,
        } for row in rows]}), 200
    finally:
        session.close()


@bp.route("/organizations/<organization_id>/members", methods=["POST"])
@require_auth("manage:organizations")
def add_member(organization_id: str):
    return jsonify({
        "error": "invitation_required",
        "message": "Invite the user and require verified invitation acceptance before granting membership.",
    }), 410


@bp.route("/organizations/<organization_id>/usage", methods=["GET"])
@require_auth("read:usage")
def usage_summary(organization_id: str):
    tenant_id = _tenant_scope()
    return jsonify(_get_service().get_usage_summary(tenant_id, organization_id)), 200


@bp.route("/organizations/<organization_id>/approvals", methods=["GET", "POST"])
@require_auth("manage:organizations")
def create_approval(organization_id: str):
    if request.method == "GET":
        session = _resolve_session_factory()()
        try:
            rows = session.query(OrganizationApproval).filter_by(
                organization_id=organization_id,
                tenant_id=_tenant_scope(),
            ).order_by(OrganizationApproval.created_at.desc()).all()
            return jsonify({"items": [{
                "id": row.id,
                "request_type": row.request_type,
                "requested_by": row.requested_by,
                "approver_id": row.approver_id,
                "status": row.status,
                "reason": row.reason,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
            } for row in rows]}), 200
        finally:
            session.close()
    payload = request.get_json(silent=True) or {}
    session = _resolve_session_factory()()
    try:
        tenant_id = _tenant_scope()
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).first()
        if organization is None:
            return jsonify({"error": "not_found"}), 404

        approval = OrganizationApproval(
            id=f"approval_{__import__('uuid').uuid4().hex[:12]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            request_type=payload.get("request_type", "create"),
            requested_by=str(get_current_user().user_id),
            reason=payload.get("reason"),
            approval_metadata=payload.get("metadata") or payload.get("approval_metadata") or {},
            status="pending",
        )
        session.add(approval)
        _record_organization_audit(
            session,
            tenant_id=tenant_id,
            actor_id=str(get_current_user().user_id),
            action="organization.approval.requested",
            resource_type="organization_approval",
            resource_id=approval.id,
            details={
                "organization_id": organization_id,
                "request_type": approval.request_type,
                "reason": approval.reason or "Organization approval requested.",
            },
        )
        session.commit()
        session.refresh(approval)
        return jsonify({"status": "pending", "approval": {
            "id": approval.id,
            "tenant_id": approval.tenant_id,
            "organization_id": approval.organization_id,
            "status": approval.status,
        }}), 201
    finally:
        session.close()


@bp.route("/organizations/<organization_id>/approvals/<approval_id>/review", methods=["POST"])
@require_auth("manage:organizations")
def review_approval(organization_id: str, approval_id: str):
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_approval_review"}), 400
    session = _resolve_session_factory()()
    try:
        approval = session.query(OrganizationApproval).filter_by(
            id=approval_id, organization_id=organization_id, tenant_id=_tenant_scope()
        ).with_for_update().first()
        if approval is None:
            return jsonify({"error": "not_found"}), 404
        if approval.status != "pending":
            return jsonify({"error": "approval_not_reviewable"}), 409
        reviewer_id = str(get_current_user().user_id)
        if approval.requested_by == reviewer_id:
            return jsonify({"error": "approval_separation_of_duties"}), 409
        requested_status = payload.get("status", "approved")
        if approval.request_type == "onboarding_submission":
            return jsonify({
                "error": "use_onboarding_application_review",
                "message": "Review onboarding applications through the application review workflow.",
            }), 409
        if approval.request_type == "create":
            if requested_status not in {"approved", "rejected"}:
                return jsonify({"error": "invalid_review_status"}), 400
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=approval.tenant_id,
            ).with_for_update().first()
            if organization is None or organization.status != "draft":
                return jsonify({"error": "organization_not_reviewable"}), 409
            reason = payload.get("reason")
            if reason is not None and (
                not isinstance(reason, str) or len(reason.strip()) > 1000
            ):
                return jsonify({"error": "invalid_review_reason"}), 400
            if requested_status == "approved":
                owner = session.query(UserAccount).filter_by(
                    id=organization.owner_user_id,
                    tenant_id=organization.tenant_id,
                    status="active",
                ).with_for_update().one_or_none() if organization.owner_user_id else None
                membership = session.query(OrganizationMembership).filter_by(
                    tenant_id=organization.tenant_id,
                    organization_id=organization.id,
                    user_id=organization.owner_user_id,
                    role="owner",
                    active=True,
                ).with_for_update().one_or_none() if organization.owner_user_id else None
                attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
                if (
                    owner is None
                    or membership is None
                    or attributes.get("email_verified") is not True
                    or attributes.get("onboarding_completed") is not True
                ):
                    return jsonify({"error": "organization_owner_not_ready"}), 409
                organization.status = "active"
                event_type = "activated"
            else:
                organization.status = "rejected"
                event_type = "rejected"
            session.add(TenantLifecycleEvent(
                id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
                tenant_id=organization.tenant_id,
                organization_id=organization.id,
                event_type=event_type,
                reason=(reason.strip() if isinstance(reason, str) and reason.strip() else
                        "Organization creation approved." if requested_status == "approved" else
                        "Organization creation rejected."),
                actor_user_id=reviewer_id,
                created_at=datetime.now(timezone.utc),
            ))
        approval.status = requested_status
        approval.approver_id = reviewer_id
        approval.reason = payload.get("reason") or approval.reason
        approval.reviewed_at = datetime.now(timezone.utc)
        _record_organization_audit(
            session,
            tenant_id=approval.tenant_id,
            actor_id=reviewer_id,
            action="organization.approval.reviewed",
            resource_type="organization_approval",
            resource_id=approval.id,
            details={
                "organization_id": organization_id,
                "request_type": approval.request_type,
                "from_status": "pending",
                "to_status": approval.status,
                "reason": approval.reason or "Organization approval reviewed.",
            },
        )
        session.commit()
        return jsonify({"status": approval.status, "approval": {"id": approval.id, "status": approval.status}}), 200
    finally:
        session.close()
