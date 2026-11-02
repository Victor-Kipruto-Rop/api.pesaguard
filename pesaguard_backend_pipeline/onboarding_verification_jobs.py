"""Durable request and document-integrity helpers for onboarding verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from onboarding_evidence import OnboardingEvidenceError, validate_evidence_file


class OnboardingVerificationError(ValueError):
    """Raised when persisted evidence fails an integrity check."""


def build_verification_manifest(
    profile: dict[str, Any],
    documents: list[dict[str, str]],
    secret: bytes,
) -> str:
    if not secret:
        raise ValueError("A verification manifest secret is required.")
    manifest = {
        "profile": profile,
        "documents": sorted(
            documents,
            key=lambda document: (document["document_type"], document["content_sha256"]),
        ),
    }
    serialized = json.dumps(manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret, serialized.encode("utf-8"), hashlib.sha256).hexdigest()


def validate_stored_evidence(
    filename: str,
    content_type: str,
    content: bytes,
    expected_sha256: str,
) -> None:
    actual_sha256 = hashlib.sha256(content).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise OnboardingVerificationError("Stored evidence integrity validation failed.")
    try:
        validate_evidence_file(filename, content_type, content)
    except OnboardingEvidenceError as exc:
        raise OnboardingVerificationError("Stored evidence integrity validation failed.") from exc
