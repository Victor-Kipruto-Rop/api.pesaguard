"""RQ worker for durable organization-onboarding verification submissions."""

from __future__ import annotations

import base64
import binascii
import hmac
import os
import re
from datetime import datetime, timedelta, timezone
from io import BytesIO

from data_protection import decrypt_value
from onboarding_verification_jobs import (
    OnboardingVerificationError,
    build_verification_manifest,
    validate_stored_evidence,
)
from onboarding_verification_checks import (
    analyze_document_checks,
    registry_name_match_check,
)
from onboarding_evidence import MAX_ONBOARDING_EVIDENCE_BYTES
from r2_storage import create_r2_storage
from tenant_context import tenant_scope


def _document_signals(content: bytes, content_type: str) -> tuple[dict[str, object], str]:
    """Inspect supported documents locally with bounded page/image processing."""
    import fitz
    from PIL import Image, ExifTags
    import pytesseract

    metadata: dict[str, object] = {}
    text_parts: list[str] = []
    now_year = datetime.now(timezone.utc).year

    if content_type == "application/pdf":
        with fitz.open(stream=content, filetype="pdf") as document:
            if document.page_count > 10:
                raise ValueError("The document exceeds the automated review page limit.")
            metadata.update({
                key: value
                for key, value in (document.metadata or {}).items()
                if value
            })
            creation_year = re.search(r"D:(\d{4})", str(metadata.get("creationDate") or ""))
            modified_year = re.search(r"D:(\d{4})", str(metadata.get("modDate") or ""))
            if creation_year and modified_year and int(creation_year.group(1)) > int(modified_year.group(1)) + 1:
                metadata["timestamp_discrepancy"] = True
            for page in document:
                embedded_text = page.get_text("text")
                if embedded_text.strip():
                    text_parts.append(embedded_text)
                    continue
                if page.rect.width * 1.25 * page.rect.height * 1.25 > 20_000_000:
                    raise ValueError("The document page exceeds the image processing limit.")
                image_bytes = page.get_pixmap(matrix=fitz.Matrix(1.25, 1.25), alpha=False).tobytes("png")
                with Image.open(BytesIO(image_bytes)) as image:
                    if image.width * image.height > 20_000_000:
                        raise ValueError("The document page exceeds the image processing limit.")
                    text_parts.append(pytesseract.image_to_string(image, timeout=15))
        creation_date = str(metadata.get("creationDate") or "")
        date_match = re.search(r"D:(\d{4})", creation_date)
        if date_match and (int(date_match.group(1)) < 1980 or int(date_match.group(1)) > now_year + 1):
            metadata["timestamp_discrepancy"] = True
    else:
        with Image.open(BytesIO(content)) as image:
            if image.width * image.height > 20_000_000:
                raise ValueError("The document image exceeds the processing limit.")
            image.load()
            exif = image.getexif()
            tags = {ExifTags.TAGS.get(tag, str(tag)): value for tag, value in exif.items()}
            metadata.update({
                key: str(value)
                for key, value in tags.items()
                if key in {"Software", "DateTime", "DateTimeOriginal", "DateTimeDigitized"}
            })
            timestamp = str(
                tags.get("DateTimeOriginal")
                or tags.get("DateTimeDigitized")
                or tags.get("DateTime")
                or ""
            )
            date_match = re.match(r"(\d{4}):", timestamp)
            if date_match and (int(date_match.group(1)) < 1980 or int(date_match.group(1)) > now_year + 1):
                metadata["timestamp_discrepancy"] = True
            original = str(tags.get("DateTimeOriginal") or "")
            digitized = str(tags.get("DateTimeDigitized") or "")
            try:
                if original and digitized:
                    original_time = datetime.strptime(original, "%Y:%m:%d %H:%M:%S")
                    digitized_time = datetime.strptime(digitized, "%Y:%m:%d %H:%M:%S")
                    if abs(original_time - digitized_time) > timedelta(days=365):
                        metadata["timestamp_discrepancy"] = True
            except ValueError:
                metadata["timestamp_discrepancy"] = True
            text_parts.append(pytesseract.image_to_string(image, timeout=15))
    return metadata, "\n".join(text_parts)


def _load_document_content(document, storage=None) -> bytes:
    if document.r2_key:
        object_store = storage or create_r2_storage()
        body = object_store.get_object(document.r2_key)
        try:
            content = body.read(MAX_ONBOARDING_EVIDENCE_BYTES + 1)
        finally:
            body.close()
    else:
        encoded_content = decrypt_value(document.encrypted_content)
        content = base64.b64decode(encoded_content, validate=True)
    if len(content) > MAX_ONBOARDING_EVIDENCE_BYTES:
        raise OnboardingVerificationError("Stored evidence exceeds the processing size limit.")
    return content


def process_onboarding_verification(
    tenant_id: str,
    user_id: str,
    verification_job_id: str,
) -> None:
    """Verify persisted bytes, then hold the submission for human review."""
    from app_4_advanced_features import (
        SessionLocal,
        OnboardingEvidenceDocument,
        OnboardingVerificationJob,
        UserAccount,
        _onboarding_verification_profile,
    )

    with tenant_scope(tenant_id):
        session = SessionLocal()
        try:
            job = session.query(OnboardingVerificationJob).filter_by(
                id=verification_job_id,
                tenant_id=tenant_id,
                user_id=user_id,
            ).with_for_update().first()
            if job is None or job.status in {"failed", "review_required", "verified", "rejected"}:
                return
            account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
            if account is None:
                job.status = "failed"
                job.reason_code = "onboarding_account_missing"
                job.completed_at = datetime.now(timezone.utc)
                session.commit()
                return

            job.status = "processing"
            job.updated_at = datetime.now(timezone.utc)
            session.commit()

            stored_data = ((account.attributes or {}).get("onboarding") or {}).get("data")
            if not isinstance(stored_data, dict):
                job.status = "review_required"
                job.integrity_status = "review_required"
                job.reason_code = "onboarding_data_unavailable"
                job.completed_at = datetime.now(timezone.utc)
                session.commit()
                return
            profile = _onboarding_verification_profile(account)
            if profile is None:
                job.status = "review_required"
                job.integrity_status = "review_required"
                job.reason_code = "onboarding_data_unavailable"
                job.completed_at = datetime.now(timezone.utc)
                session.commit()
                return
            documents = session.query(OnboardingEvidenceDocument).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            ).order_by(OnboardingEvidenceDocument.document_type.asc()).all()
            document_manifest = [
                {
                    "document_type": document.document_type,
                    "content_sha256": document.content_sha256,
                }
                for document in documents
            ]
            secret = os.getenv("JWT_SECRET_KEY", "").encode("utf-8")
            expected_manifest = build_verification_manifest(profile, document_manifest, secret)
            if not hmac.compare_digest(expected_manifest, job.manifest_sha256):
                job.status = "review_required"
                job.integrity_status = "review_required"
                job.reason_code = "submission_changed_during_processing"
                job.completed_at = datetime.now(timezone.utc)
                session.commit()
                return

            checks: list[dict[str, object]] = []
            try:
                onboarding_state = (account.attributes or {}).get("onboarding")
                kra_validation = (
                    onboarding_state.get("kra_pin_validation")
                    if isinstance(onboarding_state, dict)
                    else None
                )
                if isinstance(kra_validation, dict) and kra_validation.get("pin_active") is True:
                    name_matches = kra_validation.get("name_matches")
                    checks.append(registry_name_match_check(
                        name_matches if isinstance(name_matches, bool) else None
                    ))
                storage = create_r2_storage() if any(document.r2_key for document in documents) else None
                for document in documents:
                    content = _load_document_content(document, storage)
                    validate_stored_evidence(
                        document.file_name,
                        document.content_type,
                        content,
                        document.content_sha256,
                    )
                    duplicate = session.query(OnboardingEvidenceDocument.id).filter(
                        OnboardingEvidenceDocument.tenant_id == tenant_id,
                        OnboardingEvidenceDocument.content_sha256 == document.content_sha256,
                        OnboardingEvidenceDocument.id != document.id,
                    ).first() is not None
                    try:
                        metadata, ocr_text = _document_signals(content, document.content_type)
                    except (ImportError, RuntimeError, ValueError):
                        metadata, ocr_text = {}, ""
                    checks.extend(analyze_document_checks(
                        content=content,
                        expected_sha256=document.content_sha256,
                        expected_entity_name=(
                            profile.get("legal_registered_name")
                            or profile.get("organization_name")
                            or ""
                        ),
                        expected_registration_number=profile.get("registration_number", ""),
                        expected_incorporation_date=profile.get("incorporation_date", ""),
                        document_type=document.document_type,
                        tax_identifier=profile.get("tax_identifier", ""),
                        content_type=document.content_type,
                        metadata=metadata,
                        ocr_text=ocr_text,
                        is_duplicate=duplicate,
                    ))
            except (OnboardingVerificationError, ValueError, TypeError, binascii.Error):
                job.status = "review_required"
                job.integrity_status = "review_required"
                job.reason_code = "evidence_integrity_review_required"
                job.completed_at = datetime.now(timezone.utc)
                session.commit()
                return

            job.verification_checks = checks
            job.integrity_status = "passed"
            job.status = "review_required"
            flagged_check = next(
                (
                    check for check in checks
                    if check["status"] in {"review_required", "failed"}
                ),
                None,
            )
            job.reason_code = (
                flagged_check["reason_code"]
                if flagged_check
                else "automated_checks_passed_pending_human_review"
            )
            job.completed_at = datetime.now(timezone.utc)
            job.updated_at = job.completed_at
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


def mark_onboarding_verification_job_failed(job, connection, exception_type, exception, traceback) -> None:
    """Persist exhausted RQ failures without recording user data or exception text."""
    tenant_id, user_id, verification_job_id = getattr(job, "args", (None, None, None))
    if not all(isinstance(value, str) and value for value in (tenant_id, user_id, verification_job_id)):
        return
    from app_4_advanced_features import SessionLocal, OnboardingVerificationJob

    with tenant_scope(tenant_id):
        with SessionLocal() as session:
            record = session.query(OnboardingVerificationJob).filter_by(
                id=verification_job_id,
                tenant_id=tenant_id,
                user_id=user_id,
            ).with_for_update().first()
            if record is None or record.status in {"verified", "rejected"}:
                return
            record.status = "failed"
            record.reason_code = "verification_worker_failed"
            record.completed_at = datetime.now(timezone.utc)
            record.updated_at = record.completed_at
            session.commit()
