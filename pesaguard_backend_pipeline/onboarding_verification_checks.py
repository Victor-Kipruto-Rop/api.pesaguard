"""Conservative automated checks for onboarding evidence."""

from __future__ import annotations

import hashlib
import re
from datetime import date
from io import BytesIO
from typing import Any

from string_matching import levenshtein_similarity

_EDITING_TOOL = re.compile(r"photoshop|gimp|illustrator|affinity|acrobat pro", re.IGNORECASE)
_MAX_IMAGE_PIXELS = 20_000_000
_INCORPORATION_DATE_LABEL = re.compile(
    r"\b(?:date\s+of\s+incorporation|incorporation\s+date|date\s+registered|registration\s+date)\b",
    re.IGNORECASE,
)
_ISO_DATE = re.compile(r"\b(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})\b")
_DAY_FIRST_DATE = re.compile(r"\b(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})\b")


def _document_creation_year(metadata: dict[str, Any]) -> int | None:
    for key in ("creationDate", "DateTimeOriginal", "DateTimeDigitized", "DateTime"):
        value = metadata.get(key)
        if not isinstance(value, str):
            continue
        match = re.search(r"(?:D:)?(\d{4})(?:[:\-]?\d{2})?", value)
        if match:
            return int(match.group(1))
    return None


def _ocr_incorporation_date(ocr_text: str) -> date | None:
    lines = ocr_text.splitlines()
    for index, line in enumerate(lines):
        if len(line) > 512 or not _INCORPORATION_DATE_LABEL.search(line):
            continue
        labeled_text = line
        if index + 1 < len(lines) and len(lines[index + 1]) <= 512:
            labeled_text = f"{line} {lines[index + 1]}"

        match = _ISO_DATE.search(labeled_text)
        try:
            if match:
                year, month, day = (int(part) for part in match.groups())
            else:
                match = _DAY_FIRST_DATE.search(labeled_text)
                if not match:
                    continue
                day, month, year = (int(part) for part in match.groups())
            return date(year, month, day)
        except ValueError:
            continue
    return None


def _ela_metrics(content: bytes, content_type: str) -> dict[str, float] | None:
    if content_type != "image/jpeg":
        return None

    from PIL import Image, ImageChops, ImageStat

    with Image.open(BytesIO(content)) as source:
        if source.format != "JPEG":
            raise ValueError("JPEG evidence does not match its declared file type.")
        if source.width * source.height > _MAX_IMAGE_PIXELS:
            raise ValueError("The document image exceeds the processing limit.")
        source.load()
        original = source.convert("RGB")

    encoded = BytesIO()
    original.save(encoded, format="JPEG", quality=90)
    encoded.seek(0)
    with Image.open(encoded) as recompressed:
        difference = ImageChops.difference(original, recompressed.convert("RGB"))
        statistics = ImageStat.Stat(difference)
        mean_pixel_error = sum(statistics.mean) / len(statistics.mean)
        maximum_pixel_error = max(channel_max for _, channel_max in statistics.extrema)
        high_difference = difference.convert("L").point(
            lambda value: 255 if value >= 32 else 0
        )
        high_difference_pixel_ratio = (
            high_difference.histogram()[255] / (original.width * original.height)
        )
    return {
        "mean_pixel_error": round(mean_pixel_error, 4),
        "maximum_pixel_error": float(maximum_pixel_error),
        "high_difference_pixel_ratio": round(high_difference_pixel_ratio, 4),
    }


def registry_name_match_check(name_matches: bool | None) -> dict[str, Any]:
    if name_matches is True:
        return {
            "type": "registry_name_match",
            "status": "passed",
            "reason_code": "registry_name_match_passed",
        }
    return {
        "type": "registry_name_match",
        "status": "review_required",
        "reason_code": (
            "registry_name_mismatch"
            if name_matches is False
            else "registry_name_comparison_unavailable"
        ),
    }


def _normalized(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


def analyze_document_checks(
    *,
    content: bytes,
    expected_sha256: str,
    expected_entity_name: str,
    expected_registration_number: str,
    expected_incorporation_date: str,
    document_type: str,
    tax_identifier: str,
    content_type: str,
    metadata: dict[str, Any],
    ocr_text: str,
    is_duplicate: bool,
) -> list[dict[str, Any]]:
    actual_sha256 = hashlib.sha256(content).hexdigest()
    if not expected_sha256 or actual_sha256 != expected_sha256:
        return [{
            "type": "document_integrity",
            "status": "failed",
            "reason_code": "evidence_integrity_mismatch",
        }]

    results = [{
        "type": "document_integrity",
        "status": "passed",
        "reason_code": "evidence_integrity_passed",
    }]
    results.append({
        "type": "document_duplication",
        "status": "review_required" if is_duplicate else "passed",
        "reason_code": "duplicate_document" if is_duplicate else "unique_document",
    })

    metadata_values = " ".join(str(value) for value in metadata.values())
    incorporation_year_match = re.fullmatch(r"(\d{4})-\d{2}-\d{2}", expected_incorporation_date)
    if expected_incorporation_date and not incorporation_year_match:
        raise ValueError("The saved incorporation date is invalid.")
    document_year = _document_creation_year(metadata)
    predates_incorporation = bool(
        incorporation_year_match
        and document_year is not None
        and document_year < int(incorporation_year_match.group(1))
    )
    metadata_flagged = bool(
        _EDITING_TOOL.search(metadata_values)
        or metadata.get("timestamp_discrepancy") is True
        or predates_incorporation
    )
    results.append({
        "type": "document_metadata",
        "status": "review_required" if metadata_flagged else "passed",
        "reason_code": (
            "document_predates_incorporation"
            if predates_incorporation
            else "editing_software_metadata"
            if metadata_flagged
            else "metadata_clear"
        ),
    })

    if document_type == "certificate_of_incorporation":
        extracted_incorporation_date = _ocr_incorporation_date(ocr_text)
        expected_date = (
            date.fromisoformat(expected_incorporation_date)
            if expected_incorporation_date
            else None
        )
        date_matches = (
            extracted_incorporation_date is not None
            and expected_date is not None
            and extracted_incorporation_date == expected_date
        )
        results.append({
            "type": "document_incorporation_date",
            "status": "passed" if date_matches else "review_required",
            "reason_code": (
                "ocr_incorporation_date_match"
                if date_matches
                else "ocr_incorporation_date_mismatch"
                if extracted_incorporation_date is not None and expected_date is not None
                else "ocr_incorporation_date_unavailable"
                if extracted_incorporation_date is None
                else "profile_incorporation_date_unavailable"
            ),
        })

    ela_metrics = _ela_metrics(content, content_type)
    if ela_metrics is not None:
        results.append({
            "type": "image_error_level_analysis",
            "status": "informational",
            "reason_code": "ela_signal_requires_human_interpretation",
            **ela_metrics,
        })

    normalized_text = _normalized(ocr_text)
    normalized_name = _normalized(expected_entity_name)
    normalized_lines = [
        _normalized(line)
        for line in ocr_text.splitlines()
        if line.strip() and len(line) <= 512
    ]
    entity_similarity = (
        max(
            levenshtein_similarity(normalized_name, line)
            for line in normalized_lines
        )
        if normalized_name and len(normalized_name) <= 512 and normalized_lines
        else 0.0
    )
    normalized_registration = _normalized(expected_registration_number)
    entity_matches = bool(
        normalized_name
        and entity_similarity >= 0.85
    )
    registration_matches = (
        not normalized_registration
        or f" {normalized_registration} " in f" {normalized_text} "
    )
    results.append({
        "type": "document_entity_match",
        "status": "passed" if entity_matches and registration_matches else "review_required",
        "reason_code": (
            "ocr_unavailable"
            if not normalized_text
            else
            "entity_and_registration_match"
            if entity_matches and registration_matches
            else "entity_or_registration_mismatch"
        ),
    })

    normalized_pin = re.sub(r"\s+", "", tax_identifier or "").upper()
    try:
        if not re.fullmatch(r"[AP]\d{9}[A-Z0-9]", normalized_pin):
            raise ValueError("Invalid KRA PIN structure.")
        tax_status = "passed"
        tax_reason = "tax_identifier_format_valid"
    except ValueError:
        tax_status = "review_required"
        tax_reason = "tax_identifier_format_invalid"
    results.append({
        "type": "tax_identifier_format",
        "status": tax_status,
        "reason_code": tax_reason,
    })
    return results
