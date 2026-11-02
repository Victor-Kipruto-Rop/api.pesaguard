import hashlib

import pytest

from app_4_advanced_features import _onboarding_verification_job_status
from models import OnboardingVerificationJob
from onboarding_verification_jobs import (
    OnboardingVerificationError,
    build_verification_manifest,
    validate_stored_evidence,
)


@pytest.mark.parametrize(
    ("job_status", "expected_status"),
    [
        ("queued", "pending"),
        ("processing", "in_progress"),
        ("review_required", "review_required"),
        ("verified", "verified"),
        ("rejected", "rejected"),
        ("failed", "verification_unavailable"),
    ],
)
def test_public_status_maps_persisted_job_states(job_status, expected_status):
    job = OnboardingVerificationJob(
        id="onbverify_test",
        status=job_status,
        integrity_status="pending",
    )

    result = _onboarding_verification_job_status(job)

    assert result["status"] == expected_status
    assert result["checks"][1]["status"] == "unavailable"
    assert result["checks"][2]["status"] == (
        "passed" if job_status == "verified"
        else "failed" if job_status == "rejected"
        else "pending"
    )


def test_verification_manifest_is_order_independent_and_changes_with_evidence():
    first_documents = [
        {"document_type": "certificate_of_incorporation", "content_sha256": "a" * 64},
        {"document_type": "memorandum_articles", "content_sha256": "b" * 64},
    ]
    profile = {"organization_name": "Example Ltd", "registration_number": "C123"}

    secret = b"test-manifest-secret"
    assert build_verification_manifest(profile, first_documents, secret) == build_verification_manifest(
        profile,
        list(reversed(first_documents)),
        secret,
    )
    assert build_verification_manifest(profile, first_documents, secret) != build_verification_manifest(
        profile,
        [first_documents[0], {**first_documents[1], "content_sha256": "c" * 64}],
        secret,
    )


def test_worker_checks_stored_file_digest_and_signature_without_claiming_authenticity():
    content = b"%PDF-1.7\ncertificate"

    assert validate_stored_evidence(
        "certificate.pdf",
        "application/pdf",
        content,
        hashlib.sha256(content).hexdigest(),
    ) is None

    with pytest.raises(OnboardingVerificationError, match="integrity"):
        validate_stored_evidence(
            "certificate.pdf",
            "application/pdf",
            content + b"tampered",
            hashlib.sha256(content).hexdigest(),
        )

    with pytest.raises(OnboardingVerificationError, match="integrity"):
        validate_stored_evidence(
            "certificate.pdf",
            "application/pdf",
            b"<html>forged</html>",
            hashlib.sha256(b"<html>forged</html>").hexdigest(),
        )
