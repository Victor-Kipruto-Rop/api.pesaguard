"""Authenticated tenant onboarding API.

Onboarding state is scoped to the authenticated user and tenant. Sensitive
identity fields are encrypted before persistence. Evidence files require an
explicit persistent storage directory; this module never silently writes
customer documents to an ephemeral deployment filesystem.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Callable

from flask import Blueprint, Response, jsonify, request
from werkzeug.utils import secure_filename

from pesaguard_backend_pipeline.auth_rbac import get_current_user, require_auth
from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value, protect_payload, unprotect_payload
from pesaguard_backend_pipeline.models import Organization, OrganizationApproval, OrganizationMembership, UserAccount

logger = logging.getLogger("pesaguard.onboarding")
bp = Blueprint("tenant_onboarding", __name__)

_STEPS = {"organization", "verification", "sources", "reconciliation", "security", "review"}
_EVIDENCE_TYPES = {
    "certificate_of_incorporation",
    "memorandum_articles",
    "beneficial_ownership_disclosure",
    "regulatory_license",
}
_CONTENT_TYPES = {
    "application/pdf": (b"%PDF-",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
}
_MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
_MAX_ONBOARDING_BYTES = 1024 * 1024

_DEFAULT_DATA = {
    "organization_name": "", "organization_description": "", "legal_registered_name": "",
    "organization_type": "", "organization_type_other": "", "industry": "", "industry_other": "",
    "registration_status": "", "registration_number": "", "incorporation_date": "",
    "registration_country": "KE", "registration_authority": "", "tax_identifier": "",
    "verification_people": [], "ownership_records": [], "authorized_representatives": [],
    "license_sector": "not_applicable", "employee_count": "", "branch_count": "",
    "business_size": "", "finance_user_count": "", "country": "KE", "region": "", "city": "",
    "physical_address": "", "postal_address": "", "postal_code": "", "business_email": "",
    "contact_phone": "", "business_website": "", "organization_logo": "",
    "primary_contact_name": "", "primary_contact_title": "", "primary_contact_email": "",
    "primary_contact_phone": "", "preferred_display_name": "", "workspace_name": "",
    "workspace_slug": "", "default_currency": "KES", "time_zone": "Africa/Nairobi",
    "use_cases": [], "monthly_volume": "", "reconciliation_method": "", "terms_accepted": False,
    "payment_source": "mpesa", "record_source": "", "selected_source_ids": [],
    "selected_service_ids": [], "financial_source_configurations": {},
    "mpesa_configuration_draft": {"shortcode": "", "shortcode_type": "", "business_identifier_name": "", "register_callbacks": False}, "reconciliation_draft": None,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _principal():
    user = get_current_user()
    user_id = str(getattr(user, "user_id", "") or "").strip()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not user_id or not tenant_id:
        return None, None
    return user_id, tenant_id


def _account(session, user_id: str, tenant_id: str):
    return session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).with_for_update().first()


def _state(account) -> dict[str, Any]:
    attributes = dict(account.attributes or {})
    state = attributes.get("onboarding")
    if not isinstance(state, dict):
        state = {}
    data = dict(_DEFAULT_DATA)
    saved = state.get("data")
    if isinstance(saved, dict):
        data.update(saved)
    return {
        "attributes": attributes,
        "state": state,
        "data": data,
        "documents": attributes.get("onboarding_evidence", [])
            if isinstance(attributes.get("onboarding_evidence", []), list) else [],
    }


def _client_data(data: dict[str, Any]) -> dict[str, Any]:
    safe = dict(data)
    pin = safe.get("tax_identifier", "")
    if isinstance(pin, str) and pin.startswith("enc:v1:"):
        safe["tax_identifier"] = decrypt_value(pin)
    return unprotect_payload(safe)


def _persisted_data(data: dict[str, Any]) -> dict[str, Any]:
    safe = protect_payload(data)
    pin = safe.get("tax_identifier", "")
    if isinstance(pin, str) and pin and not pin.startswith("enc:v1:"):
        safe["tax_identifier"] = encrypt_value(pin.strip().upper())
    return safe


def _slug(value: str, user_id: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:72] or "organization"
    suffix = re.sub(r"[^a-z0-9]", "", user_id.lower())[-8:] or uuid.uuid4().hex[:8]
    return f"{base}-{suffix}"


def _ensure_organization(session, account, state, user_id: str, tenant_id: str):
    existing_id = state["state"].get("organization_id")
    organization = None
    if isinstance(existing_id, str) and existing_id:
        organization = session.query(Organization).filter_by(
            id=existing_id, tenant_id=tenant_id
        ).first()
    name = str(state["data"].get("organization_name") or "").strip()
    if not name:
        return organization
    if organization is None:
        organization = Organization(
            id=f"org_{uuid.uuid4().hex}",
            tenant_id=tenant_id,
            name=name[:255],
            slug=_slug(name, user_id),
            owner_user_id=user_id,
            status="pending",
            settings={"onboarding_state": "in_progress"},
        )
        session.add(organization)
        session.flush()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id, user_id=user_id, organization_id=organization.id
        ).first()
        if membership is None:
            session.add(OrganizationMembership(
                id=f"orgmem_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization.id,
                role="owner",
                active=True,
            ))
        state["state"]["organization_id"] = organization.id
    else:
        organization.name = name[:255]
        organization.settings = {
            **(organization.settings or {}),
            "onboarding_state": "in_progress",
        }
    return organization


def _current_tax_identifier(state: dict[str, Any]) -> str:
    value = state["data"].get("tax_identifier", "")
    if isinstance(value, str) and value.startswith("enc:v1:"):
        value = decrypt_value(value)
    return str(value or "").strip().upper()


def _kra_pin_is_currently_verified(state: dict[str, Any]) -> bool:
    kra = state["attributes"].get("kra_pin_verification")
    tax_identifier = _current_tax_identifier(state)
    if not tax_identifier or not isinstance(kra, dict) or kra.get("status") != "verified":
        return False
    fingerprint = hashlib.sha256(tax_identifier.encode("utf-8")).hexdigest()
    return bool(kra.get("pin_sha256")) and kra.get("pin_sha256") == fingerprint


def _verification_payload(state: dict[str, Any]) -> dict[str, Any]:
    data = state["data"]
    kra_verified = _kra_pin_is_currently_verified(state)
    documents = state["documents"]
    doc_types = {
        item.get("document_type") for item in documents
        if isinstance(item, dict) and item.get("storage_status") == "stored"
    }
    profile_ok = bool(data.get("organization_name") and data.get("organization_type"))
    evidence_ok = {
        "certificate_of_incorporation", "memorandum_articles",
        "beneficial_ownership_disclosure",
    }.issubset(doc_types)
    license_required = data.get("license_sector") not in (None, "", "not_applicable")
    license_ok = not license_required or "regulatory_license" in doc_types
    current_status = state["state"].get("verification_status", "not_started")
    checks = [
        {"type": "organization_profile", "status": "passed" if profile_ok else "not_started",
         "required": True, "message": "Organization profile captured." if profile_ok else "Complete the organization profile."},
        {"type": "kra_pin", "status": "passed" if kra_verified else ("not_started" if not data.get("tax_identifier") else "pending"),
         "required": bool(data.get("tax_identifier")), "message": "KRA PIN verified." if kra_verified else "KRA verification is not confirmed."},
        {"type": "legal_evidence", "status": "passed" if evidence_ok else "not_started",
         "required": True, "message": "Required legal evidence is stored." if evidence_ok else "Upload all required legal evidence documents."},
        {"type": "regulatory_license", "status": "passed" if license_ok else "not_started",
         "required": license_required, "message": "Regulatory evidence is stored." if license_ok else "Upload the required sector license."},
    ]
    return {
        "status": current_status,
        "policy_version": "2026-11",
        "checks": checks,
        "updated_at": state["state"].get("verification_updated_at"),
    }


def create_onboarding_blueprint(session_factory: Callable[[], Any]):
    @bp.get("/sign-in/options")
    def get_sign_in_options():
        # Password authentication is implemented. SSO and usernameless passkey
        # login remain disabled until their complete callback ceremonies exist.
        return jsonify({"data": {
            "password_enabled": True,
            "sso_providers": [],
            "sso_exchange_available": False,
        }}), 200

    @bp.get("/onboarding")
    @require_auth()
    def get_onboarding_status():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            state = _state(account)
            completed = state["state"].get("completed") is True
            current_step = "complete" if completed else state["state"].get("current_step", "organization")
            attributes = state["attributes"]
            return jsonify({
                "onboarding_required": not completed,
                "current_step": current_step,
                "data": _client_data(state["data"]),
                "kra_pin_verified": isinstance(attributes.get("kra_pin_verification"), dict)
                    and attributes["kra_pin_verification"].get("status") == "verified",
                "supported_currencies": ["KES", "USD", "EUR", "GBP", "UGX", "TZS", "RWF"],
                "supported_time_zones": ["Africa/Nairobi", "Africa/Kampala", "Africa/Dar_es_Salaam", "UTC"],
                "organization_id": state["state"].get("organization_id"),
                "user": {
                    "display_name": str(attributes.get("display_name") or account.username or ""),
                    "email": str(account.email or ""),
                    "email_verified": bool(attributes.get("email_verified")),
                },
            }), 200

    @bp.post("/onboarding/progress")
    @require_auth()
    def save_onboarding_progress():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return jsonify({"error": "invalid_request", "message": "current_step and data are required."}), 400
        step = str(payload.get("current_step") or "")
        if step not in _STEPS:
            return jsonify({"error": "invalid_onboarding_step"}), 422
        try:
            if len(json.dumps(payload["data"], ensure_ascii=False, allow_nan=False).encode("utf-8")) > _MAX_ONBOARDING_BYTES:
                return jsonify({"error": "onboarding_payload_too_large"}), 413
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_onboarding_data"}), 422
        with session_factory() as session:
            account = _account(session, user_id, tenant_id)
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            state = _state(account)
            if state["state"].get("completed") is True:
                return jsonify({"error": "onboarding_already_completed"}), 409
            merged = dict(state["data"])
            for key, value in payload["data"].items():
                if key in _DEFAULT_DATA:
                    merged[key] = value
            if not isinstance(merged.get("organization_name"), str) or not isinstance(merged.get("organization_type"), str):
                return jsonify({"error": "invalid_organization_profile"}), 422
            current_pin = str(merged.get("tax_identifier") or "").strip().upper()
            previous_kra = state["attributes"].get("kra_pin_verification")
            if isinstance(previous_kra, dict) and previous_kra.get("status") == "verified":
                current_fingerprint = hashlib.sha256(current_pin.encode("utf-8")).hexdigest() if current_pin else ""
                if current_fingerprint != previous_kra.get("pin_sha256"):
                    state["attributes"]["kra_pin_verification"] = {
                        **previous_kra,
                        "status": "superseded",
                        "verified_at": None,
                    }
            persisted = _persisted_data(merged)
            state["data"] = merged
            state["state"]["data"] = persisted
            state["state"]["current_step"] = step
            state["state"]["updated_at"] = _now()
            _ensure_organization(session, account, state, user_id, tenant_id)
            state["attributes"]["onboarding"] = state["state"]
            account.attributes = state["attributes"]
            session.commit()
            return jsonify({
                "onboarding_required": True,
                "current_step": step,
                "data": _client_data(merged),
            }), 200

    @bp.get("/onboarding/verification")
    @require_auth()
    def get_organization_verification():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            return jsonify(_verification_payload(_state(account))), 200

    @bp.post("/onboarding/verification/submit")
    @require_auth()
    def submit_organization_verification():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = _account(session, user_id, tenant_id)
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            state = _state(account)
            status = _verification_payload(state)
            outstanding = [
                check["type"] for check in status["checks"]
                if check["required"] and check["status"] != "passed"
            ]
            if outstanding:
                return jsonify({
                    "error": "verification_requirements_incomplete",
                    "message": "Complete the required verification checks before submitting.",
                    "outstanding_checks": outstanding,
                }), 422
            organization = _ensure_organization(session, account, state, user_id, tenant_id)
            if organization is None:
                return jsonify({"error": "organization_profile_required"}), 422
            approval = session.query(OrganizationApproval).filter_by(
                tenant_id=tenant_id,
                organization_id=organization.id,
                request_type="organization_verification",
                status="pending",
            ).first()
            if approval is None:
                session.add(OrganizationApproval(
                    id=f"approval_{uuid.uuid4().hex}",
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                    request_type="organization_verification",
                    requested_by=user_id,
                    status="pending",
                    approval_metadata={"source": "tenant_onboarding", "policy_version": "2026-11"},
                ))
            state["state"]["verification_status"] = "pending"
            state["state"]["verification_updated_at"] = _now()
            state["attributes"]["onboarding"] = state["state"]
            account.attributes = state["attributes"]
            session.commit()
            return jsonify(_verification_payload(state)), 200

    @bp.get("/onboarding/registry-lookup")
    @require_auth()
    def lookup_onboarding_registry():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            state = _state(account)
            organization_id = state["state"].get("organization_id")
            data = _client_data(state["data"])
            if not organization_id:
                return jsonify({"error": "organization_profile_required"}), 409
            registration_number = str(data.get("registration_number") or "").strip()
            tax_pin = str(data.get("tax_identifier") or "").strip()
        if not registration_number and not tax_pin:
            return jsonify({"error": "registry_identifier_required", "message": "Enter a registration number or KRA PIN."}), 422
        try:
            from pesaguard_backend_pipeline.registry_datasource_client import (
                DatasourceContractError, DatasourceNotConfigured, DatasourceUnavailable,
                RegistryDatasourceClient,
            )
            result = RegistryDatasourceClient().lookup(
                registration_number=registration_number or None,
                tax_pin=None if registration_number else tax_pin,
                correlation_id=str(uuid.uuid4()),
            )
        except DatasourceNotConfigured:
            return jsonify({"error": "registry_datasource_not_configured", "message": "Registry lookup is not configured for this environment."}), 503
        except DatasourceUnavailable:
            return jsonify({"error": "registry_datasource_unavailable", "message": "Registry lookup is temporarily unavailable."}), 503
        except DatasourceContractError:
            return jsonify({"error": "registry_datasource_invalid_response", "message": "Registry lookup returned an invalid response."}), 502
        organization = result.get("organization")
        if isinstance(organization, dict):
            organization = {
                "legal_name": organization.get("legal_name"),
                "registration_number": organization.get("registration_number"),
                "registry_record_status": organization.get("registry_record_status"),
                "data_quality_status": organization.get("data_quality_status"),
            }
        found = bool(result.get("found")) and isinstance(organization, dict)
        return jsonify({
            "found": found,
            "status": "candidate_found" if found else "not_found",
            "organization": organization if found else None,
            "last_imported_at": result.get("last_imported_at"),
            "authoritative": False,
            "verification_effect": "none",
            "message": "Registry match found. This is evidence only and does not approve the organization."
                if found else "No registry match was found. This result does not determine verification.",
        }), 200

    @bp.get("/onboarding/verification-documents")
    @require_auth()
    def list_onboarding_evidence():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            documents = _state(account)["documents"]
            public_documents = [{key: value for key, value in item.items() if key != "storage_key"} for item in documents if isinstance(item, dict)]
            return jsonify({"documents": public_documents}), 200

    @bp.post("/onboarding/verification-documents")
    @require_auth()
    def upload_onboarding_evidence():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        storage_root = os.getenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", "").strip()
        if not storage_root:
            return jsonify({
                "error": "evidence_storage_not_configured",
                "message": "Secure persistent evidence storage is not configured for this environment.",
            }), 503
        document_type = str(request.form.get("document_type") or "")
        uploaded = request.files.get("file")
        if document_type not in _EVIDENCE_TYPES or uploaded is None:
            return jsonify({"error": "invalid_evidence_upload"}), 400
        filename = secure_filename(uploaded.filename or "")
        content_type = uploaded.mimetype or ""
        if not filename or content_type not in _CONTENT_TYPES:
            return jsonify({"error": "unsupported_evidence_file", "message": "Upload a PDF, JPEG, or PNG file."}), 415
        content = uploaded.stream.read(_MAX_DOCUMENT_BYTES + 1)
        if not content or len(content) > _MAX_DOCUMENT_BYTES:
            return jsonify({"error": "evidence_file_size_invalid"}), 413
        if not any(content.startswith(signature) for signature in _CONTENT_TYPES[content_type]):
            return jsonify({"error": "evidence_file_signature_invalid"}), 415
        document_id = f"evidence_{uuid.uuid4().hex}"
        root = Path(storage_root).expanduser().resolve()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = (root / f"{document_id}.bin").resolve()
        if target.parent != root:
            return jsonify({"error": "invalid_evidence_storage_path"}), 400
        descriptor = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            encrypted_content = encrypt_value(base64.b64encode(content).decode("ascii")).encode("ascii")
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(encrypted_content)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            logger.exception("Evidence file persistence failed for tenant %s", tenant_id)
            return jsonify({"error": "evidence_storage_failed"}), 503
        metadata = {
            "id": document_id,
            "document_type": document_type,
            "file_name": filename[:255],
            "content_type": content_type,
            "size_bytes": len(content),
            "content_sha256": hashlib.sha256(content).hexdigest(),
            "uploaded_at": _now(),
            "storage_status": "stored",
            "storage_key": target.name,
        }
        with session_factory() as session:
            account = _account(session, user_id, tenant_id)
            if account is None:
                target.unlink(missing_ok=True)
                return jsonify({"error": "account_not_found"}), 404
            attributes = dict(account.attributes or {})
            documents = attributes.get("onboarding_evidence", [])
            if not isinstance(documents, list):
                documents = []
            old = [item for item in documents if isinstance(item, dict) and item.get("document_type") == document_type]
            documents = [item for item in documents if not (isinstance(item, dict) and item.get("document_type") == document_type)]
            attributes["onboarding_evidence"] = documents + [metadata]
            account.attributes = attributes
            session.commit()
        for item in old:
            old_key = item.get("storage_key")
            if isinstance(old_key, str) and re.fullmatch(r"evidence_[a-f0-9]+\.bin", old_key):
                (root / old_key).unlink(missing_ok=True)
        public_metadata = {key: value for key, value in metadata.items() if key != "storage_key"}
        return jsonify({"document": public_metadata}), 201

    @bp.delete("/onboarding/verification-documents/<document_id>")
    @require_auth()
    def delete_onboarding_evidence(document_id: str):
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        storage_root = os.getenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", "").strip()
        with session_factory() as session:
            account = _account(session, user_id, tenant_id)
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            attributes = dict(account.attributes or {})
            documents = attributes.get("onboarding_evidence", [])
            match = next((item for item in documents if isinstance(item, dict) and item.get("id") == document_id), None)
            if match is None:
                return jsonify({"error": "evidence_document_not_found"}), 404
            attributes["onboarding_evidence"] = [item for item in documents if item.get("id") != document_id]
            account.attributes = attributes
            session.commit()
        key = match.get("storage_key")
        if storage_root and isinstance(key, str) and re.fullmatch(r"evidence_[a-f0-9]+\.bin", key):
            root = Path(storage_root).expanduser().resolve()
            (root / key).unlink(missing_ok=True)
        return jsonify({"status": "deleted"}), 200

    def _review_document_content(metadata: dict[str, Any]) -> bytes:
        storage_root = os.getenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", "").strip()
        storage_key = metadata.get("storage_key")
        if not storage_root or not isinstance(storage_key, str) or not re.fullmatch(r"evidence_[a-f0-9]+\.bin", storage_key):
            raise FileNotFoundError("Persistent evidence storage is unavailable.")
        root = Path(storage_root).expanduser().resolve()
        target = (root / storage_key).resolve()
        if target.parent != root:
            raise FileNotFoundError("Evidence storage key is invalid.")
        encoded = decrypt_value(target.read_text(encoding="ascii"))
        content = base64.b64decode(encoded, validate=True)
        if hashlib.sha256(content).hexdigest() != metadata.get("content_sha256"):
            raise ValueError("Evidence document integrity check failed.")
        return content

    @bp.get("/review/onboarding-verification")
    @require_auth("manage:settings")
    def get_onboarding_verification_review_queue():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        try:
            limit = int(request.args.get("limit", "50"))
            offset = int(request.args.get("offset", "0"))
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_pagination"}), 400
        if limit < 1 or limit > 100 or offset < 0:
            return jsonify({"error": "invalid_pagination"}), 400
        with session_factory() as session:
            approvals = session.query(OrganizationApproval).filter_by(
                tenant_id=tenant_id,
                request_type="organization_verification",
                status="pending",
            ).order_by(OrganizationApproval.created_at.asc()).offset(offset).limit(limit).all()
            items = []
            for approval in approvals:
                organization = session.query(Organization).filter_by(
                    id=approval.organization_id,
                    tenant_id=tenant_id,
                ).first()
                if organization is None:
                    continue
                items.append({
                    "job_id": approval.id,
                    "organization_name": organization.name,
                    "status": "review_required",
                    "reason_code": approval.reason or "organization_verification_pending",
                    "submitted_at": approval.created_at.isoformat() if approval.created_at else None,
                })
            return jsonify({"items": items, "limit": limit, "offset": offset}), 200

    @bp.get("/review/onboarding-verification/<job_id>")
    @require_auth("manage:settings")
    def get_onboarding_verification_review_detail(job_id: str):
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            approval = session.query(OrganizationApproval).filter_by(
                id=job_id,
                tenant_id=tenant_id,
                request_type="organization_verification",
                status="pending",
            ).first()
            if approval is None:
                return jsonify({"error": "review_job_not_found"}), 404
            organization = session.query(Organization).filter_by(
                id=approval.organization_id,
                tenant_id=tenant_id,
            ).first()
            account = session.query(UserAccount).filter_by(
                id=approval.requested_by,
                tenant_id=tenant_id,
            ).first()
            if organization is None or account is None:
                return jsonify({"error": "review_subject_not_found"}), 404
            state = _state(account)
            data = _client_data(state["data"])
            documents = [
                {key: value for key, value in item.items() if key != "storage_key"}
                for item in state["documents"] if isinstance(item, dict)
            ]
            integrity_status = "passed"
            reason_code = None
            try:
                for item in state["documents"]:
                    if isinstance(item, dict):
                        _review_document_content(item)
            except (OSError, ValueError, TypeError):
                integrity_status = "review_required"
                reason_code = "evidence_integrity_check_failed"
            return jsonify({
                "job_id": approval.id,
                "status": "review_required",
                "integrity_status": integrity_status,
                "reason_code": reason_code,
                "created_at": approval.created_at.isoformat() if approval.created_at else None,
                "updated_at": approval.reviewed_at.isoformat() if approval.reviewed_at else None,
                "verification_checks": [
                    {
                        "type": "evidence_integrity",
                        "status": "passed" if integrity_status == "passed" else "review_required",
                        "reason_code": reason_code or "evidence_integrity_verified",
                    }
                ],
                "profile": {
                    "organization_name": str(data.get("organization_name") or organization.name),
                    "legal_registered_name": str(data.get("legal_registered_name") or ""),
                    "organization_type": str(data.get("organization_type") or ""),
                    "registration_status": str(data.get("registration_status") or ""),
                    "registration_number": str(data.get("registration_number") or ""),
                    "registration_country": str(data.get("registration_country") or ""),
                    "registration_authority": str(data.get("registration_authority") or ""),
                    "tax_identifier": str(data.get("tax_identifier") or ""),
                    "license_sector": str(data.get("license_sector") or "not_applicable"),
                    "industry": str(data.get("industry") or ""),
                    "verification_people": data.get("verification_people") or [],
                    "ownership_records": data.get("ownership_records") or [],
                    "authorized_representatives": data.get("authorized_representatives") or [],
                },
                "documents": documents,
            }), 200

    @bp.get("/review/onboarding-verification/<job_id>/documents/<document_id>")
    @require_auth("manage:settings")
    def download_onboarding_verification_review_document(job_id: str, document_id: str):
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            approval = session.query(OrganizationApproval).filter_by(
                id=job_id,
                tenant_id=tenant_id,
                request_type="organization_verification",
                status="pending",
            ).first()
            if approval is None:
                return jsonify({"error": "review_job_not_found"}), 404
            account = session.query(UserAccount).filter_by(
                id=approval.requested_by,
                tenant_id=tenant_id,
            ).first()
            if account is None:
                return jsonify({"error": "review_subject_not_found"}), 404
            documents = _state(account)["documents"]
            metadata = next(
                (item for item in documents if isinstance(item, dict) and item.get("id") == document_id),
                None,
            )
            if metadata is None:
                return jsonify({"error": "evidence_document_not_found"}), 404
            try:
                content = _review_document_content(metadata)
            except FileNotFoundError:
                return jsonify({"error": "evidence_storage_unavailable"}), 503
            except (OSError, ValueError, TypeError):
                logger.exception("Evidence integrity validation failed for review job %s", job_id)
                return jsonify({"error": "evidence_integrity_check_failed"}), 409
            filename = secure_filename(str(metadata.get("file_name") or "evidence-document")) or "evidence-document"
            return Response(
                content,
                mimetype=str(metadata.get("content_type") or "application/octet-stream"),
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "Cache-Control": "private, no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            ), 200

    @bp.post("/review/onboarding-verification/<job_id>")
    @require_auth("manage:settings")
    def decide_onboarding_verification_review(job_id: str):
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_request"}), 400
        decision = str(payload.get("decision") or "")
        reason = str(payload.get("reason") or "").strip()
        if decision not in {"approve", "reject"} or len(reason) > 500 or (decision == "reject" and not reason):
            return jsonify({"error": "invalid_review_decision"}), 422
        with session_factory() as session:
            approval = session.query(OrganizationApproval).filter_by(
                id=job_id,
                tenant_id=tenant_id,
                request_type="organization_verification",
                status="pending",
            ).with_for_update().first()
            if approval is None:
                return jsonify({"error": "review_job_not_found"}), 404
            organization = session.query(Organization).filter_by(
                id=approval.organization_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            account = session.query(UserAccount).filter_by(
                id=approval.requested_by,
                tenant_id=tenant_id,
            ).with_for_update().first()
            if organization is None or account is None:
                return jsonify({"error": "review_subject_not_found"}), 404
            state = _state(account)
            if decision == "approve":
                approval.status = "approved"
                organization.status = "active"
                state["state"]["verification_status"] = "verified"
                state["state"]["verification_updated_at"] = _now()
                result_status = "verified"
            else:
                approval.status = "rejected"
                approval.reason = reason
                organization.status = "rejected"
                state["state"]["verification_status"] = "rejected"
                state["state"]["verification_updated_at"] = _now()
                result_status = "rejected"
            approval.approver_id = user_id
            approval.reviewed_at = datetime.now(timezone.utc)
            approval.approval_metadata = {
                **(approval.approval_metadata or {}),
                "review_decision": decision,
                "review_reason": reason or None,
                "reviewed_by": user_id,
            }
            state["attributes"]["onboarding"] = state["state"]
            account.attributes = state["attributes"]
            session.commit()
            return jsonify({
                "job_id": approval.id,
                "status": result_status,
                "review_id": approval.id,
                "updated_at": approval.reviewed_at.isoformat(),
            }), 200

    @bp.post("/onboarding/complete")
    @require_auth()
    def complete_onboarding():
        user_id, tenant_id = _principal()
        if not user_id:
            return jsonify({"error": "authenticated_identity_required"}), 401
        with session_factory() as session:
            account = _account(session, user_id, tenant_id)
            if account is None:
                return jsonify({"error": "account_not_found"}), 404
            state = _state(account)
            if state["state"].get("completed") is True:
                organization_id = state["state"].get("organization_id")
                return jsonify({"onboarding_required": False, "organization_id": organization_id}), 200
            data = state["data"]
            if not data.get("terms_accepted") or not data.get("organization_name") or not data.get("organization_type") or not data.get("contact_phone"):
                return jsonify({"error": "onboarding_incomplete", "message": "Complete the organization profile and accept the terms."}), 422
            if data.get("tax_identifier") and not _kra_pin_is_currently_verified(state):
                return jsonify({"error": "kra_verification_required", "message": "Verify the current KRA PIN before completing onboarding."}), 422
            verification = _verification_payload(state)
            if state["state"].get("verification_status") not in {"pending", "verified"}:
                return jsonify({"error": "organization_verification_not_submitted", "message": "Submit the required organization verification evidence first."}), 422
            organization = _ensure_organization(session, account, state, user_id, tenant_id)
            if organization is None:
                return jsonify({"error": "organization_profile_required"}), 422
            organization.settings = {
                **(organization.settings or {}),
                "onboarding_state": "submitted",
                "onboarding_completed_at": _now(),
            }
            state["state"]["completed"] = True
            state["state"]["current_step"] = "complete"
            state["state"]["completed_at"] = _now()
            state["attributes"]["onboarding"] = state["state"]
            account.attributes = state["attributes"]
            session.commit()
            return jsonify({"onboarding_required": False, "organization_id": organization.id}), 200

    return bp
