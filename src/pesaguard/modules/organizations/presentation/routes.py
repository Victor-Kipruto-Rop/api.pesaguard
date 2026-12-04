from __future__ import annotations

from collections.abc import Callable
import re
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Blueprint, Flask, current_app, g, has_app_context, jsonify, request
from auth_rbac import AuthRBAC, get_current_user, require_auth
from pesaguard.modules.organizations.application.service import (
    OrganizationOwnerNotFound,
    TenantOrganizationService,
)
from pesaguard_backend_pipeline.models import (
    Department,
    Organization,
    OrganizationApproval,
    OrganizationMembership,
    OnboardingSubmission,
    Team,
    UserAccount,
)

bp = Blueprint("tenant_org_routes", __name__, url_prefix="/api/v1")
_SESSION_FACTORY_EXTENSION = "pesaguard.organizations.session_factory"
service = None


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
    global service
    if service is None:
        service = TenantOrganizationService(session_factory=_resolve_session_factory())
    return service


def _tenant_scope() -> Optional[str]:
    user = get_current_user()
    if user and getattr(user, "tenant_id", None):
        return str(user.tenant_id)
    raise PermissionError("authenticated tenant context is required")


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
    payload = request.get_json(silent=True) or {}
    tenant_id = _tenant_scope()
    owner_user_id = payload.get("owner_user_id")
    if owner_user_id is None:
        owner_user_id = str(get_current_user().user_id)
    elif not isinstance(owner_user_id, str) or not owner_user_id.strip():
        return jsonify({"error": "invalid_owner"}), 400
    try:
        org = _get_service().create_organization(
            name=payload.get("name"),
            tenant_id=tenant_id,
            owner_user_id=owner_user_id.strip(),
            settings=payload.get("settings") or {},
        )
    except OrganizationOwnerNotFound:
        return jsonify({"error": "owner_not_found"}), 404
    return jsonify({"status": "created", "organization": org}), 201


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
    editable_settings = {
        "organization_logo",
        "logo_url",
        "time_zone",
        "currency",
        "date_format",
        "contact_email",
        "daily_digest",
        "exception_alerts",
    }
    settings_update = payload.get("settings", {})
    if not isinstance(settings_update, dict) or set(settings_update) - editable_settings:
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
        team = _get_service().create_team(organization_id, payload.get("name"), tenant_id=_tenant_scope())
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


@bp.route("/organizations/<organization_id>/approvals", methods=["POST"])
@require_auth("manage:organizations")
def create_approval(organization_id: str):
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
    session = _resolve_session_factory()()
    try:
        approval = session.query(OrganizationApproval).filter_by(
            id=approval_id, organization_id=organization_id, tenant_id=_tenant_scope()
        ).first()
        if approval is None:
            return jsonify({"error": "not_found"}), 404
        requested_status = payload.get("status", "approved")
        submission = None
        organization = None
        if approval.request_type == "onboarding_submission":
            if requested_status not in {"approved", "rejected", "needs_information"}:
                return jsonify({"error": "invalid_review_status"}), 400
            if approval.status == "cancelled":
                return jsonify({"error": "approval_not_reviewable"}), 409
            submission = session.query(OnboardingSubmission).filter_by(
                activation_workflow_id=approval.id,
                tenant_id=approval.tenant_id,
                organization_id=approval.organization_id,
            ).with_for_update().first()
            if submission is None:
                return jsonify({"error": "not_found"}), 404
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=approval.tenant_id,
            ).with_for_update().first()
            if organization is None:
                return jsonify({"error": "not_found"}), 404
            submission.status = requested_status
            submission.updated_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        approval.status = requested_status
        approval.approver_id = str(get_current_user().user_id)
        approval.reason = payload.get("reason") or approval.reason
        approval.reviewed_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        if submission is not None and requested_status == "approved" and organization is not None:
            owner = session.query(UserAccount).filter_by(
                id=organization.owner_user_id,
                tenant_id=organization.tenant_id,
            ).with_for_update().first()
            verification = (owner.attributes or {}).get("organization_verification", {}) if owner else {}
            if isinstance(verification, dict) and verification.get("status") in {"verified", "not_required"}:
                organization.status = "active"
                settings = dict(organization.settings or {})
                activation = dict(settings.get("activation") or {})
                activation.update({
                    "status": "ACTIVE",
                    "activated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
                    "activated_by_user_id": str(get_current_user().user_id),
                })
                settings["activation"] = activation
                organization.settings = settings
                if owner is not None:
                    attributes = dict(owner.attributes or {})
                    onboarding_activation = dict(attributes.get("onboarding_activation") or {})
                    onboarding_activation.update({
                        "status": "ACTIVE",
                        "activated_at": activation["activated_at"],
                    })
                    attributes["onboarding_activation"] = onboarding_activation
                    owner.attributes = attributes
        session.commit()
        return jsonify({"status": approval.status, "approval": {"id": approval.id, "status": approval.status}}), 200
    finally:
        session.close()
