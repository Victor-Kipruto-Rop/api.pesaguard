"""Validation helpers for private organization onboarding evidence."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
import re
from typing import Any

MAX_ONBOARDING_EVIDENCE_BYTES = 5 * 1024 * 1024

_SUPPORTED_EVIDENCE_TYPES = {
    ".pdf": ("application/pdf", b"%PDF-"),
    ".jpg": ("image/jpeg", b"\xff\xd8\xff"),
    ".jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    ".png": ("image/png", b"\x89PNG\r\n\x1a\n"),
}


class OnboardingEvidenceError(ValueError):
    """Raised when an uploaded onboarding evidence file is not supported."""


def normalize_verification_people(value: object) -> list[dict[str, str]]:
    """Validate and normalize directors and beneficial owners without attesting verification."""
    if not isinstance(value, list) or len(value) > 20:
        raise OnboardingEvidenceError("Add no more than 20 directors or beneficial owners.")

    people = []
    seen_ids = set()
    for person in value:
        if not isinstance(person, dict) or set(person) != {
            "name", "role", "id_type", "id_number", "email", "phone",
        }:
            raise OnboardingEvidenceError("A director or beneficial owner entry is invalid.")
        normalized = {
            key: field.strip() if isinstance(field, str) else ""
            for key, field in person.items()
        }
        name = normalized["name"]
        role = normalized["role"]
        id_type = normalized["id_type"]
        id_number = normalized["id_number"]
        email = normalized["email"]
        phone = normalized["phone"]
        normalized_id = id_number.casefold()
        if (
            not name or len(name) > 160
            or role not in {"director", "ubo", "director_ubo"}
            or id_type not in {"national_id", "passport"}
            or not _valid_id_number(id_number)
            or normalized_id in seen_ids
            or len(email) > 254
            or not _valid_email(email)
            or not _valid_phone(phone)
        ):
            raise OnboardingEvidenceError(
                "Check each person's name, role, identification number, email, and phone number."
            )
        seen_ids.add(normalized_id)
        people.append(normalized)
    return people


def normalize_ownership_records(value: object) -> list[dict[str, str]]:
    """Validate organization ownership declarations, allowing incomplete autosave drafts."""
    if not isinstance(value, list) or len(value) > 20:
        raise OnboardingEvidenceError("Add no more than 20 organization ownership records.")

    normalized_records = []
    seen_ids = set()
    fields = {
        "id": 80,
        "name": 160,
        "relationship": 120,
        "percentage": 8,
        "voting_rights": 8,
        "control_basis": 160,
        "parent_entity": 160,
        "country": 2,
        "evidence": 160,
    }
    for record in value:
        if not isinstance(record, dict) or set(record) != {
            *fields,
            "owner_type",
            "directness",
        }:
            raise OnboardingEvidenceError("An organization ownership entry is invalid.")
        if any(not isinstance(record[key], str) for key in fields):
            raise OnboardingEvidenceError("Ownership details must be submitted as text.")
        normalized = {
            key: record[key].strip()
            for key in fields
        }
        record_id = normalized["id"]
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", record_id)
            or record_id.casefold() in seen_ids
            or any(len(normalized[key]) > maximum for key, maximum in fields.items())
            or any(any(ord(character) < 32 for character in field) for field in normalized.values())
            or record.get("owner_type") not in {"individual", "legal-entity"}
            or record.get("directness") not in {"direct", "indirect"}
            or (normalized["country"] and not re.fullmatch(r"[A-Za-z]{2}", normalized["country"]))
        ):
            raise OnboardingEvidenceError("Check the ownership record values and try again.")
        for percentage_key in ("percentage", "voting_rights"):
            percentage = normalized[percentage_key]
            if percentage:
                try:
                    number = Decimal(percentage)
                except InvalidOperation as exc:
                    raise OnboardingEvidenceError("Ownership percentages must be numbers from 0 to 100.") from exc
                if not number.is_finite() or number < 0 or number > 100:
                    raise OnboardingEvidenceError("Ownership percentages must be numbers from 0 to 100.")
        seen_ids.add(record_id.casefold())
        normalized_records.append({
            **normalized,
            "owner_type": record["owner_type"],
            "directness": record["directness"],
            "country": normalized["country"].upper(),
        })
    return normalized_records


def normalize_authorized_representatives(value: object) -> list[dict[str, Any]]:
    """Validate representative declarations without accepting client verification claims."""
    if not isinstance(value, list) or len(value) > 20:
        raise OnboardingEvidenceError("Add no more than 20 authorized representatives.")

    normalized_records = []
    seen_ids = set()
    scalar_fields = {
        "id": 80,
        "name": 160,
        "role": 120,
        "email": 254,
        "phone": 16,
        "authority_basis": 160,
    }
    for record in value:
        if not isinstance(record, dict) or set(record) != {*scalar_fields, "permissions"}:
            raise OnboardingEvidenceError("An authorized representative entry is invalid.")
        if any(not isinstance(record[key], str) for key in scalar_fields):
            raise OnboardingEvidenceError("Representative details must be submitted as text.")
        normalized = {
            key: record[key].strip()
            for key in scalar_fields
        }
        record_id = normalized["id"]
        permissions = record["permissions"]
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", record_id)
            or record_id.casefold() in seen_ids
            or any(len(normalized[key]) > maximum for key, maximum in scalar_fields.items())
            or any(any(ord(character) < 32 for character in field) for field in normalized.values())
            or not isinstance(permissions, list)
            or len(permissions) > 20
            or any(
                not isinstance(permission, str)
                or not permission.strip()
                or len(permission.strip()) > 80
                or any(ord(character) < 32 for character in permission)
                for permission in permissions
            )
            or len({permission.strip().casefold() for permission in permissions}) != len(permissions)
            or (normalized["email"] and not _valid_email(normalized["email"]))
            or (normalized["phone"] and not _valid_phone(normalized["phone"]))
        ):
            raise OnboardingEvidenceError("Check the authorized representative details and try again.")
        seen_ids.add(record_id.casefold())
        normalized_records.append({
            **normalized,
            "permissions": [permission.strip() for permission in permissions],
        })
    return normalized_records


def required_evidence_types(license_sector: str) -> set[str]:
    """Resolve the mandatory legal evidence and any sector-specific license evidence."""
    required = {
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    }
    if license_sector != "not_applicable":
        required.add("regulatory_license")
    return required


def _valid_id_number(value: str) -> bool:
    return 4 <= len(value) <= 64 and value[0].isalnum() and all(
        character.isalnum() or character in " /-" for character in value
    )


def _valid_email(value: str) -> bool:
    if any(character.isspace() for character in value) or value.count("@") != 1:
        return False
    local, _, domain = value.partition("@")
    return bool(local and "." in domain and not domain.startswith(".") and not domain.endswith("."))


def _valid_phone(value: str) -> bool:
    return (
        len(value) >= 8
        and len(value) <= 16
        and value.startswith("+")
        and value[1:].isdigit()
        and value[1] != "0"
    )


def validate_evidence_file(filename: str, content_type: str, content: bytes) -> str:
    """Validate size, extension, declared type, and file signature."""
    if not content:
        raise OnboardingEvidenceError("The selected file is empty.")
    if len(content) > MAX_ONBOARDING_EVIDENCE_BYTES:
        raise OnboardingEvidenceError("Choose a file no larger than 5 MB.")

    extension = Path(filename or "").suffix.lower()
    supported = _SUPPORTED_EVIDENCE_TYPES.get(extension)
    if supported is None:
        raise OnboardingEvidenceError("Upload a PDF, JPG, or PNG file.")

    expected_type, signature = supported
    declared_type = content_type.lower().split(";", 1)[0].strip()
    if (
        declared_type not in {"", "application/octet-stream", expected_type}
        or not content.startswith(signature)
    ):
        raise OnboardingEvidenceError(
            "The file contents do not match the selected PDF, JPG, or PNG format."
        )
    return expected_type
